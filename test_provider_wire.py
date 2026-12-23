"""Loopback-only actual IMAP/SMTP conversation: no messages are sent or read."""
import datetime
import gc
import os
import pathlib
import socket
import socketserver
import ssl
import tempfile
import threading
import unittest
from unittest import mock

# Import the common harness to set the webmail data directory before importing app.
from test_multiprovider import app, mp

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
except ImportError:
    x509 = None


class Peer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Dialogue(socketserver.BaseRequestHandler):
    def handle(self):
        srv = self.server
        endpoint = srv.spec
        is_imap, explicit = srv.is_imap, srv.explicit
        conn = self.request
        if not explicit:
            try: conn=srv.tls.wrap_socket(conn,server_side=True)
            except (ssl.SSLError,OSError): return
        def line(): return conn.makefile("rb",buffering=0)
        with conn:
            stream=line()
            try:
                conn.sendall(b"* OK fixture IMAP ready\r\n" if is_imap else b"220 mail.test ESMTP ready\r\n")
                while True:
                    raw = stream.readline(4096)
                    if not raw: return
                    # Never log authentication data, even in fixtures.
                    parts=raw.strip().split(b" ",2)
                    if is_imap:
                        tag,cmd=parts[:2]
                        srv.events.append(cmd.decode())
                        if cmd==b"CAPABILITY": conn.sendall(b"* CAPABILITY IMAP4rev1 ID\r\n")
                        elif cmd==b"ID": conn.sendall(b"* ID NIL\r\n")
                        elif cmd==b"EXAMINE": conn.sendall(b"* 0 EXISTS\r\n")
                        elif cmd==b"LOGOUT": conn.sendall(b"* BYE finished\r\n"+tag+b" OK done\r\n");return
                        elif cmd!=b"LOGIN": raise AssertionError(f"unexpected IMAP verb {cmd!r}")
                        conn.sendall(tag+b" OK ready\r\n")
                    else:
                        cmd=parts[0].upper()
                        srv.events.append(cmd.decode())
                        if cmd==b"EHLO":
                            if explicit and not isinstance(conn,ssl.SSLSocket):
                                tail=b"STARTTLS" if srv.offers_tls else b"SIZE 100"
                                conn.sendall(b"250-fixture\r\n250 "+tail+b"\r\n")
                            else: conn.sendall(b"250-fixture\r\n250 AUTH PLAIN\r\n")
                        elif cmd==b"STARTTLS" and srv.offers_tls:
                            conn.sendall(b"220 Ready\r\n")
                            stream.close()
                            try: conn=srv.tls.wrap_socket(conn,server_side=True)
                            except (ssl.SSLError,OSError): return
                            stream=line()
                        elif cmd==b"AUTH":
                            if not isinstance(conn,ssl.SSLSocket): raise AssertionError("AUTH sent on an unencrypted link")
                            conn.sendall(b"235 2.7.0 OK\r\n")
                        elif cmd==b"QUIT": conn.sendall(b"221 OK\r\n");return
                        else: raise AssertionError(f"unexpected SMTP verb {cmd!r}")
            finally:
                stream.close()
                conn.close()


@unittest.skipUnless(x509, "loopback TLS fixtures need test-only cryptography")
class Wire(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="wm-loopback-wire-")
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(gc.collect)
        self.servers=[]
        self.addCleanup(self.stop)
        self.routes={}
        self.root=pathlib.Path(self.tmp.name)
        self.ca_key=ec.generate_private_key(ec.SECP256R1())
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Local test CA")])
        now=datetime.datetime.now(datetime.timezone.utc)
        self.ca=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(self.ca_key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=10)).not_valid_after(now+datetime.timedelta(days=1)).add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True).sign(self.ca_key,hashes.SHA256())
        self.capath=self.root/"ca.pem"
        self.capath.write_bytes(self.ca.public_bytes(serialization.Encoding.PEM))

    def stop(self):
        for srv in self.servers:
            srv.shutdown();srv.server_close()

    def peer(self, hostname, port, *, cert_host=None, offers_tls=True):
        key=ec.generate_private_key(ec.SECP256R1())
        now=datetime.datetime.now(datetime.timezone.utc);h=cert_host or hostname
        cert=x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,h)])).issuer_name(self.ca.subject).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=10)).not_valid_after(now+datetime.timedelta(days=1)).add_extension(x509.SubjectAlternativeName([x509.DNSName(h)]),False).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False).sign(self.ca_key,hashes.SHA256())
        cf,kf=self.root/(hostname+".crt"),self.root/(hostname+".pem")
        cf.write_bytes(cert.public_bytes(serialization.Encoding.PEM));kf.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        srv=Peer(("127.0.0.1",0),Dialogue)
        srv.tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);srv.tls.load_cert_chain(str(cf),str(kf))
        srv.is_imap=port==993;srv.explicit=port==587;srv.offers_tls=offers_tls;srv.spec=hostname;srv.events=[]
        self.routes[hostname,port]=srv.server_address
        self.servers.append(srv)
        threading.Thread(target=lambda:srv.serve_forever(poll_interval=.01),daemon=True).start()
        return srv

    def attempt(self, provider):
        real=socket.create_connection
        def connect(addr,*args,**kwargs):
            if addr not in self.routes: raise AssertionError("test must not contact external hosts")
            return real(self.routes[addr],*args,**kwargs)
        def ctx():
            c=ssl.create_default_context(cafile=str(self.capath));c.minimum_version=ssl.TLSVersion.TLSv1_2;return c
        with mock.patch.object(socket,"create_connection",side_effect=connect), mock.patch.object(mp,"tls_context",side_effect=ctx):
            app.verify_login("synthetic@example.invalid","synthetic-only",provider)

    def test_real_imaps_smtps_and_declared_client_id(self):
        a=self.peer("imap.163.com",993);b=self.peer("smtp.163.com",465)
        self.attempt("netease163")
        self.assertIn("LOGIN",a.events);self.assertIn("ID",a.events);self.assertIn("EXAMINE",a.events)
        self.assertIn("AUTH",b.events);self.assertNotIn("DATA",b.events)

    def test_real_required_starttls(self):
        a=self.peer("imap.mail.me.com",993);b=self.peer("smtp.mail.me.com",587)
        self.attempt("icloud");self.assertIn("LOGIN",a.events)
        self.assertEqual(b.events,["EHLO","STARTTLS","EHLO","AUTH","QUIT"])

    def test_real_starttls_absence_no_smtp_auth(self):
        self.peer("imap.mail.me.com",993);b=self.peer("smtp.mail.me.com",587,offers_tls=False)
        with self.assertRaises(Exception):self.attempt("icloud")
        self.assertIn("EHLO",b.events);self.assertNotIn("AUTH",b.events)

    def test_real_wrong_hostname_cannot_authenticate(self):
        self.peer("imap.mail.me.com",993);b=self.peer("smtp.mail.me.com",587,cert_host="incorrect.example.invalid")
        with self.assertRaises(ssl.SSLCertVerificationError):self.attempt("icloud")
        self.assertIn("STARTTLS",b.events);self.assertNotIn("AUTH",b.events)

if __name__=="__main__":unittest.main()
