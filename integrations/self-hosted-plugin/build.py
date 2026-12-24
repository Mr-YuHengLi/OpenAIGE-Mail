"""Build a per-instance, private OpenAIGE Mail plugin. No network calls."""
from __future__ import annotations
import argparse
import hashlib
import ipaddress
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit
import zipfile

PACKAGE_VERSION = "1.0.1"
PRODUCT_RELEASE = "Openaige2026December241510"
PLUGIN_NAME = "openaige-mail-selfhosted"
PLUGIN_SCHEMA = "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json"
MCP_SCHEMA = "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json"
OFFICIAL_CALLBACK = "https://chatgpt.com/connector_platform_oauth_redirect"
ALT_CALLBACK = re.compile(r"https://chatgpt\.com/connector/oauth/[A-Za-z0-9_-]{1,128}\Z")
CLIENT = re.compile(r"[A-Za-z0-9._~-]{12,128}\Z")
RESERVED_CLIENT_IDS = frozenset({
    "openaige-mail-chatgpt",
    "openaige-mail-public-chatgpt",
    "openaige-selfhost-mail-chatgpt",
    "openaige-workspace-private-chatgpt",
    "openaige-mail-sites-owner-v1",
    "openaige-mail-sites-actions-v1",
})
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
TLD = re.compile(r"(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})\Z")
ICON = b'<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128" viewBox="0 0 128 128"><rect x="8" y="8" width="112" height="112" rx="28" fill="#245b9e"/><rect x="29" y="40" width="70" height="48" rx="8" fill="none" stroke="#fff" stroke-width="5"/><path d="M32 44l32 24 32-24" fill="none" stroke="#fff" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/><path d="M88 82h18" stroke="#fff" stroke-width="4" stroke-linecap="round"/></svg>'
LOCAL_SUFFIXES = frozenset({"localhost", "local", "test", "invalid", "example", "internal", "onion", "lan", "home", "arpa"})

def clean_origin(value: str) -> str:
    """Accept a canonical public DNS HTTPS origin (syntax only, no resolution)."""
    if not isinstance(value, str) or not value or any(c.isspace() or ord(c)<32 or ord(c)>126 for c in value):
        raise ValueError("Enter an HTTPS origin using an ASCII public DNS hostname (use punycode for IDN).")
    if not value.startswith("https://"):
        raise ValueError("HTTPS origin required.")
    u = urlsplit(value)
    if u.username is not None or u.password is not None or u.path not in ("", "/") or u.query or u.fragment or "?" in value or "#" in value:
        raise ValueError("Origin only: no credentials, route, query or fragment.")
    if not u.hostname or u.netloc.lower()!=u.hostname or ":" in u.netloc:
        raise ValueError("Use the configured DNS hostname, without explicit port or IP address.")
    host=u.hostname
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("IP literals are not supported.")
    labels=host.split(".")
    if (len(host)>253 or len(labels)<2 or labels[-1] in LOCAL_SUFFIXES or
        not TLD.fullmatch(labels[-1]) or
        any(not LABEL.fullmatch(label) for label in labels)):
        # The current server accepts ASCII DNS labels, including xn-- IDN
        # punycode. Numeric top-level labels are not public DNS hostnames.
        raise ValueError("Use a publicly routable DNS-style hostname, not localhost or a local-only suffix.")
    return "https://"+host

def clean_client(value: str) -> str:
    if not isinstance(value,str) or not CLIENT.fullmatch(value) or value in RESERVED_CLIENT_IDS:
        raise ValueError("Use your own explicitly configured OAuth client ID (12–128 allowed ASCII characters); reserved clients are not portable.")
    return value

def clean_callback(value: str) -> str:
    # Mirrors WorkspaceAdapter's exact allowlist. Cannot register arbitrary URIs.
    if not isinstance(value,str) or not (value==OFFICIAL_CALLBACK or ALT_CALLBACK.fullmatch(value)):
        raise ValueError("Callback must match one of the exact ChatGPT redirect URI formats accepted by this server.")
    return value

def manifests(origin: str, client_id: str, callback: str,
              *, history: bool=False, attachments: bool=False, write: bool=False, send: bool=False) -> dict[str, dict]:
    origin=clean_origin(origin)
    client_id=clean_client(client_id)
    clean_callback(callback)  # server-side provisioning only; never invent callback config keys
    if send and not write:raise ValueError("Sending requires explicit --write and --send.")
    scopes=["mail.read"]
    if history:scopes.append("mail.history")
    if attachments:scopes.append("mail.attachments")
    if write:scopes.append("mail.write")
    if send:scopes.append("mail.send")
    label="OpenAIGE 多邮箱（自托管读写）" if write else "OpenAIGE 多邮箱（自托管只读）"
    purpose="Read explicitly approved mailbox data from your separately configured private instance."
    if write:
        purpose+=" Prepare temporary local text drafts or replies and set the selected message read state; no deletion or provider draft writing."
    if send:
        purpose+=" Send a single unchanged reviewed draft only after explicit mailbox-owner approval on Webmail; never retry uncertain delivery."
    else:purpose+=" Sending disabled."
    purpose+=" Use Webmail for sign-in and explicit consent. Do not send credentials, OTPs or other restricted content through AI tools. This package is not a public store listing."
    manifest={
        "$schema":PLUGIN_SCHEMA,
        "name":PLUGIN_NAME,
        "version":PACKAGE_VERSION,
        "description":"Private per-instance connector for your self-hosted OpenAIGE Mail instance.",
        "license":"AGPL-3.0-only",
        "author":{"name":"OpenAIGE"},
        "extensions":{"com.openai":{"interface":{
            "displayName":label,
            "shortDescription":"自托管多邮箱私有连接",
            "longDescription":purpose,
            "developerName":"OpenAIGE",
            "category":"Productivity",
            "capabilities":[],
            "logo":"./assets/icon.svg",
            "composerIcon":"./assets/icon.svg",
            "defaultPrompt":"查看我已明确授权的邮箱。"
        }}}
    }
    mcp={
        "$schema":MCP_SCHEMA,
        "mcpServers":{"openaige-mail-workspace":{
            "type":"streamable-http",
            "url":origin+"/mcp-workspace-mail",
            "extensions":{"com.openai":{"auth":{
                "type":"oauth",
                "authorizationUrl":origin+"/mail-workspace-oauth/authorize",
                "tokenUrl":origin+"/mail-workspace-oauth/token",
                "resource":origin+"/mcp-workspace-mail",
                "client":{"mode":"provided","clientId":client_id,"tokenEndpointAuthMethod":"none"},
                "baseScopes":scopes,
                "defaultScopes":scopes,
                "oidcEnabled":False
            }}}
        }}
    }
    return {"plugin.json":manifest,"mcp.json":mcp}

def build_zip(output: Path, files: dict[str,dict]) -> str:
    """Deterministic archive with two root JSON components and one referenced icon."""
    output=Path(output)
    if set(files)!={"plugin.json","mcp.json"}:
        raise ValueError("Unexpected archive components.")
    # Exclusive creation: never overwrite a user's existing ZIP.
    with output.open("xb") as raw:
        with zipfile.ZipFile(raw,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
            payloads={name:json.dumps(data,ensure_ascii=False,sort_keys=True,indent=2).encode("utf-8")+b"\n" for name,data in files.items()}
            payloads["assets/icon.svg"]=ICON
            for name,content in sorted(payloads.items()):
                entry=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0))
                entry.create_system=3
                entry.external_attr=(0o100644 << 16)
                entry.compress_type=zipfile.ZIP_DEFLATED
                z.writestr(entry,content,compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
    return hashlib.sha256(output.read_bytes()).hexdigest()

def configured_server_values(origin, client_id, callback, *, write=False, send=False):
    """Display only public configuration, never infer credentials/accounts."""
    clean_origin(origin)
    if send and not write:raise ValueError("Sending requires explicit --write and --send.")
    return {
        "WORKSPACE_MAIL_MCP_ENABLED":"1",
        "WORKSPACE_MAIL_MCP_CLIENT_ID":clean_client(client_id),
        "WORKSPACE_MAIL_MCP_REDIRECT_URI":clean_callback(callback),
        "WORKSPACE_MAIL_MCP_WRITE_ENABLED":"1" if write else "0",
        "WORKSPACE_MAIL_MCP_SEND_ENABLED":"1" if send else "0",
        "WORKSPACE_MAIL_NATIVE_READ_ENABLED":"0",
        "WORKSPACE_MAIL_NATIVE_ACTIONS_ENABLED":"0",
    }

def main(argv=None):
    parser=argparse.ArgumentParser(description="Build a private, per-instance OpenAIGE Mail ZIP (does not install or connect).")
    parser.add_argument("--origin",required=True,help="Your configured publicly reachable HTTPS origin; no URL path.")
    parser.add_argument("--client-id",required=True,help="Your configured OAuth public client ID, not a secret.")
    parser.add_argument("--callback",default=OFFICIAL_CALLBACK,help="Exact callback URI displayed by your supported ChatGPT client.")
    parser.add_argument("--output",required=True,type=Path,help="New ZIP path; must not already exist.")
    parser.add_argument("--history",action="store_true",help="Request optional historical/folder read access.")
    parser.add_argument("--attachments",action="store_true",help="Request optional attachment metadata/small text read access; no raw binary.")
    parser.add_argument("--write",action="store_true",help="Explicitly opt into local text drafts/replies and one-message read-state changes.")
    parser.add_argument("--send",action="store_true",help="Explicitly opt into single reviewed send; also requires --write and owner approval on Webmail.")
    args=parser.parse_args(argv)
    try:
        files=manifests(args.origin,args.client_id,args.callback,history=args.history,attachments=args.attachments,write=args.write,send=args.send)
        settings=configured_server_values(args.origin,args.client_id,args.callback,write=args.write,send=args.send)
        fingerprint=build_zip(args.output,files)
    except (OSError,ValueError) as exc:
        print(f"Build refused: {exc}",file=sys.stderr);return 2
    print(f"ZIP prepared: {args.output}\nSHA-256: {fingerprint}\nPackage: {PACKAGE_VERSION}; product source: {PRODUCT_RELEASE}")
    print("Configure your own instance with these nonsecret settings (allowlist mailbox identities separately):")
    for key,val in settings.items():print(f"{key}={val}")
    print("This did not install, authorize, connect or submit a store plugin.")
    return 0

if __name__=="__main__":
    raise SystemExit(main())
