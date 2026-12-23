"""Fixed Webmail provider registry and TLS-only IMAP/SMTP transports (stdlib).

No setting, hostname, port, redirect, TLS option or endpoint comes from the browser.
Public registry entries expose only login UX metadata.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import imaplib
import os
import re
import smtplib
import ssl
from types import MappingProxyType


@dataclass(frozen=True)
class Provider:
    id: str
    label: str
    auth: str
    domains: tuple
    hint: str
    imap: str = ""
    smtp: str = ""
    smtp_port: int = 465
    custom_domain: bool = False
    sends_to_sent: bool = False
    send_imap_id: bool = False

    @property
    def enabled(self):
        return self.auth != "oauth2" and bool(self.imap and self.smtp)

    def public(self):
        return dict(id=self.id, label=self.label, enabled=self.enabled, auth=self.auth,
                    domains=list(self.domains), hint=self.hint)


DEFAULT = "aliyun"
_REGISTRY = (
    Provider("aliyun", "阿里企业邮箱", "password_or_app_password", (),
             "输入企业邮箱密码。若管理员启用了三方客户端安全密码，请使用该安全密码，并确认已允许 IMAP/SMTP。",
             "imap.qiye.aliyun.com", "smtp.qiye.aliyun.com", custom_domain=True, send_imap_id=True),
    Provider("qq", "QQ 邮箱", "app_password", ("qq.com", "foxmail.com"),
             "在 QQ 邮箱设置中开启 IMAP/SMTP，再输入生成的 16 位授权码，不要输入 QQ 登录密码。",
             "imap.qq.com", "smtp.qq.com"),
    Provider("netease163", "网易 163 邮箱", "app_password", ("163.com",),
             "先在网易邮箱网页版开启 IMAP/SMTP，使用客户端授权码，不是网页登录密码。",
             "imap.163.com", "smtp.163.com", send_imap_id=True),
    Provider("netease126", "网易 126 邮箱", "app_password", ("126.com",),
             "先在网易邮箱网页版开启 IMAP/SMTP，使用客户端授权码，不是网页登录密码。",
             "imap.126.com", "smtp.126.com", send_imap_id=True),
    Provider("tencent_exmail", "腾讯企业邮箱", "password_or_app_password", (),
             "使用完整企业邮箱和邮箱密码；已开启安全登录时，填写客户端专用密码，并确认管理员已允许第三方客户端。",
             "imap.exmail.qq.com", "smtp.exmail.qq.com", custom_domain=True),
    Provider("gmail", "Gmail", "app_password", ("gmail.com", "googlemail.com"),
             "需要启用两步验证并使用 Google 应用专用密码。不支持生成应用专用密码的账号暂不能连接；请勿填写 Google 主密码。",
             "imap.gmail.com", "smtp.gmail.com", custom_domain=True, sends_to_sent=True),
    Provider("icloud", "iCloud 邮箱", "app_password", ("icloud.com", "me.com", "mac.com"),
             "使用主要 iCloud 邮箱地址，以及在 Apple 账户中生成的 App 专用密码，不要输入 Apple 账户主密码。",
             "imap.mail.me.com", "smtp.mail.me.com", smtp_port=587),
    Provider("yahoo", "Yahoo 邮箱", "app_password", ("yahoo.com", "ymail.com", "rocketmail.com"),
             "使用 Yahoo 国际版邮箱账户的应用专用密码，不要输入 Yahoo 主密码。本入口不支持 Yahoo! JAPAN。",
             "imap.mail.yahoo.com", "smtp.mail.yahoo.com"),
    Provider("outlook", "Outlook / Microsoft 365", "oauth2",
             ("outlook.com", "hotmail.com", "live.com", "msn.com", "outlook.cn"),
             "需要微软官方 OAuth 授权；本客户端暂未开放该登录方式，不接收微软账号密码。"),
)
PROVIDERS = MappingProxyType({p.id: p for p in _REGISTRY})
KNOWN_DOMAINS = MappingProxyType({domain: p.id for p in _REGISTRY for domain in p.domains})
# Office OAuth integration is deliberately not generalized by webmail onboarding.
def configured_pin():
    if os.environ.get("WEBMAIL_MCP_ENABLED") != "1":
        return {}
    address = os.environ.get("WEBMAIL_MCP_ALIYUN_ACCOUNT","").strip().lower()
    if not re.fullmatch(r"[a-z0-9._+%-]{1,64}@[a-z0-9-]+(?:\.[a-z0-9-]+)+",address) or len(address)>254:
        raise ValueError("WEBMAIL_MCP_ALIYUN_ACCOUNT must be one mailbox address")
    return {address: DEFAULT}

PINNED = MappingProxyType(configured_pin())


def registry():
    return {"default": DEFAULT, "providers": [p.public() for p in _REGISTRY]}


def permits(p, email_addr, stored=None):
    if not p.enabled or PINNED.get(email_addr, p.id) != p.id:
        return False
    if stored is not None:
        return stored == p.id  # Preserve already-proven legacy domain mappings.
    domain = email_addr.rsplit("@", 1)[-1]
    owner = KNOWN_DOMAINS.get(domain)
    if owner:
        return owner == p.id
    return p.custom_domain


def tls_context():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


# CPython's default IMAP command-state table does not include the standard RFC 2971 ID.
# Register only this fixed verb, not client-supplied commands or untrusted identity fields.
imaplib.Commands.setdefault("ID", ("NONAUTH", "AUTH", "SELECTED"))


def imap_login(provider_id, email_addr, secret, timeout=20):
    p = PROVIDERS[provider_id]
    if not p.enabled:
        raise ValueError("provider unavailable")
    c = imaplib.IMAP4_SSL(p.imap, 993, ssl_context=tls_context(), timeout=timeout)
    try:
        # Full address is supported by Apple's IMAP and is required for its SMTP.
        c.login(email_addr, secret)
        if p.send_imap_id and any(cap in ("ID", b"ID") for cap in getattr(c, "capabilities", ())):
            # Identify this client truthfully, without any account/recipient data.
            typ, response = c._simple_command("ID", '("name" "Openaige Webmail" "version" "1.1")')
            c._untagged_response(typ, response, "ID")
        return c
    except BaseException:
        try:
            c.shutdown()
        except OSError:
            pass
        raise


@contextmanager
def smtp_login(provider_id, email_addr, secret, timeout=20):
    p = PROVIDERS[provider_id]
    if not p.enabled:
        raise ValueError("provider unavailable")
    ctx = tls_context()
    if p.smtp_port == 465:
        with smtplib.SMTP_SSL(p.smtp, 465, timeout=timeout, context=ctx) as s:
            s.login(email_addr, secret)
            yield s
    elif p.smtp_port == 587:
        with smtplib.SMTP(p.smtp, 587, timeout=timeout) as s:
            code, _ = s.ehlo()
            if code != 250 or not s.has_extn("starttls"):
                raise smtplib.SMTPNotSupportedError("STARTTLS required")
            # SSLContext created with system trust, hostname checking; never downgrade.
            s.starttls(context=ctx)
            code, _ = s.ehlo()
            if code != 250:
                raise smtplib.SMTPException("secure EHLO failed")
            s.login(email_addr, secret)
            yield s
    else:
        raise ValueError("provider TLS port unavailable")
