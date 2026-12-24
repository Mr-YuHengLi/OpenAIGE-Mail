"""Offline generator regression. No server/network/account access."""
import io,json,hashlib,re,tempfile,unittest,zipfile
from pathlib import Path
from contextlib import redirect_stdout,redirect_stderr
from unittest.mock import patch
import build as b

ORIGIN="https://mail.example.com"
CID="example-private-client-v1"
class TestBuild(unittest.TestCase):
    def test_valid_origin(self):
        self.assertEqual(b.clean_origin("https://MAIL.EXAMPLE.COM/"),ORIGIN)
        self.assertEqual(b.clean_origin("https://xn--bcher-kva.example.com"),"https://xn--bcher-kva.example.com")
    def test_bad_origins(self):
        for bad in ("http://mail.example.com","//mail.example.com"," HTTPS://mail.example.com",
                    "https://user:pass@mail.example.com","https://mail.example.com/mcp-workspace-mail",
                    "https://mail.example.com//","https://mail.example.com?","https://mail.example.com#",
                    "https://mail.example.com?x=1","https://mail.example.com#fragment",
                    "https://mail.example.com:443","https://mail.example.com:",
                    "https://localhost","https://mail.local","https://192.168.1.1",
                    "https://[::1]","https://a..example.com","https://-mail.example.com",
                    "https://mail-.example.com","https://mail_example.com","https://mail.example.123",
                    "https://mail.example.com\n","https://mail.example.com%2f","https://中文.example.com"):
            with self.subTest(bad=bad),self.assertRaises(ValueError):b.clean_origin(bad)
    def test_client_callback(self):
        self.assertEqual(b.clean_client(CID),CID)
        for bad in ("short",CID+"\n",CID+" ",*b.RESERVED_CLIENT_IDS):
            with self.subTest(client=bad),self.assertRaises(ValueError):b.clean_client(bad)
        for good in (b.OFFICIAL_CALLBACK,"https://chatgpt.com/connector/oauth/abc_123"):self.assertEqual(b.clean_callback(good),good)
        for bad in ("https://example.com/callback",b.OFFICIAL_CALLBACK+"/",b.OFFICIAL_CALLBACK+"?x=1",b.OFFICIAL_CALLBACK+"#x",
                    "https://chatgpt.com.evil.example.com/connector/oauth/a","http://chatgpt.com/connector_platform_oauth_redirect",
                    "https://chatgpt.com/connector/oauth/a/b"):
            with self.subTest(callback=bad),self.assertRaises(ValueError):b.clean_callback(bad)
    def manifest(self,**options):
        return b.manifests(ORIGIN,CID,b.OFFICIAL_CALLBACK,**options)
    def test_manifest_shape_read(self):
        f=self.manifest()
        m=f["plugin.json"];self.assertEqual(m["$schema"],b.PLUGIN_SCHEMA)
        self.assertEqual(m["name"],b.PLUGIN_NAME)
        self.assertRegex(m["version"],r"^\d+\.\d+\.\d+$")
        self.assertEqual(m["license"],"AGPL-3.0-only")
        self.assertNotIn("interface",m);self.assertNotIn("apps",m)
        interface=m["extensions"]["com.openai"]["interface"]
        self.assertLessEqual(len(interface["shortDescription"]),30)
        self.assertLessEqual(len(interface["displayName"]),30)
        self.assertIn("只读",interface["displayName"])
        cfg=f["mcp.json"];self.assertEqual(cfg["$schema"],b.MCP_SCHEMA)
        server=next(iter(cfg["mcpServers"].values()))
        self.assertEqual(set(server),{"type","url","extensions"})
        self.assertEqual(server["type"],"streamable-http")
        self.assertEqual(server["url"],ORIGIN+"/mcp-workspace-mail")
        auth=server["extensions"]["com.openai"]["auth"]
        self.assertEqual(auth["type"],"oauth")
        self.assertEqual(auth["authorizationUrl"],ORIGIN+"/mail-workspace-oauth/authorize")
        self.assertEqual(auth["tokenUrl"],ORIGIN+"/mail-workspace-oauth/token")
        self.assertEqual(auth["resource"],server["url"])
        self.assertEqual(auth["client"],{"mode":"provided","clientId":CID,"tokenEndpointAuthMethod":"none"})
        self.assertEqual(auth["baseScopes"],["mail.read"])
        self.assertEqual(auth["defaultScopes"],["mail.read"])
        self.assertFalse(auth["oidcEnabled"])
        self.assertNotIn("headers",server)
        self.assertNotRegex(json.dumps(f),r"(?i)chatgpt\.site|openaige\.com|clientSecret|api[_-]?key|Bearer ")
    def test_scope_explicit(self):
        for opts,expected in [({"history":True,"attachments":True},["mail.read","mail.history","mail.attachments"]),
                              ({"write":True},["mail.read","mail.write"]),
                              ({"write":True,"send":True},["mail.read","mail.write","mail.send"])]:
            with self.subTest(opts=opts):
                f=self.manifest(**opts);server=next(iter(f["mcp.json"]["mcpServers"].values()))
                auth=server["extensions"]["com.openai"]["auth"]
                self.assertEqual(auth["baseScopes"],expected)
                self.assertEqual(auth["defaultScopes"],expected)
                settings=b.configured_server_values(ORIGIN,CID,b.OFFICIAL_CALLBACK,write=opts.get("write",False),send=opts.get("send",False))
                self.assertEqual(settings["WORKSPACE_MAIL_MCP_WRITE_ENABLED"],"1" if opts.get("write") else "0")
                self.assertEqual(settings["WORKSPACE_MAIL_MCP_SEND_ENABLED"],"1" if opts.get("send") else "0")
                self.assertNotIn("WORKSPACE_MAIL_MCP_ACCOUNTS",settings)
        with self.assertRaises(ValueError):self.manifest(send=True)
        with self.assertRaises(ValueError):b.configured_server_values(ORIGIN,CID,b.OFFICIAL_CALLBACK,send=True)
    def test_reproducible_zip(self):
        with tempfile.TemporaryDirectory() as d:
            first=Path(d)/"1.zip";second=Path(d)/"2.zip"
            a=b.build_zip(first,self.manifest());c=b.build_zip(second,self.manifest())
            self.assertEqual(a,c);self.assertEqual(first.read_bytes(),second.read_bytes())
            self.assertEqual(a,hashlib.sha256(first.read_bytes()).hexdigest())
            with zipfile.ZipFile(first) as z:
                self.assertEqual(z.namelist(),["assets/icon.svg","mcp.json","plugin.json"])
                self.assertIsNone(z.testzip())
                for name in ("plugin.json","mcp.json"):self.assertEqual(json.loads(z.read(name)),self.manifest()[name])
                self.assertIn(b'width="128"',z.read("assets/icon.svg"))
                self.assertNotRegex(z.read("assets/icon.svg").decode(),r"(?i)<script|onload|href=")
            with self.assertRaises(FileExistsError):b.build_zip(first,self.manifest())
    def test_cli_no_net(self):
        with tempfile.TemporaryDirectory() as d,redirect_stdout(io.StringIO()) as out,redirect_stderr(io.StringIO()),patch("socket.create_connection",side_effect=AssertionError("network called")):
            p=Path(d)/"output.zip"
            self.assertEqual(b.main(["--origin",ORIGIN,"--client-id",CID,"--output",str(p)]),0)
            self.assertTrue(p.exists())
            self.assertIn("did not install",out.getvalue())
            self.assertNotIn("WORKSPACE_MAIL_MCP_ACCOUNTS=",out.getvalue())
        with tempfile.TemporaryDirectory() as d,redirect_stderr(io.StringIO()):
            p=Path(d)/"invalid.zip"
            self.assertEqual(b.main(["--origin",ORIGIN,"--client-id",CID,"--send","--output",str(p)]),2)
            self.assertFalse(p.exists())
if __name__=="__main__":unittest.main()
