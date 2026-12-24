# OpenAIGE-Mail

一个可自托管的多邮箱 Webmail。电脑和手机使用同一套工作台，不用手填 IMAP / SMTP 地址。

**Self-hosted, multi-provider webmail for personal and custom-domain inboxes.** Manage up to ten mailboxes in a browser workspace, load mail on demand, and choose your provider without manually configuring IMAP/SMTP hosts. Optional private AI integration uses explicit mailbox-by-mailbox authorization.

[快速开始 / Quick start](#快速启动) · [AI 自托管连接包 / Private AI connector](integrations/self-hosted-plugin/README.md) · [English overview](#english-overview) · [Report an issue](https://github.com/Mr-YuHengLi/OpenAIGE-Mail/issues)

> **当前发行状态：** Webmail 与自托管连接包已公开开源；ChatGPT 商店版尚未上架。独立的第一方 [OpenAIGE Mail Workflows](public-workflow/) 是公开源码候选，提供事项和跟进提纲，不连接第三方信箱，也不发送邮件。请勿将源码下载、自托管连接或私用插件视为官方商店安装。

[反馈问题](https://github.com/Mr-YuHengLi/OpenAIGE-Mail/issues) · [GNU AGPL v3](LICENSE)

![桌面统一收件箱演示，列表逐条显示邮件所属邮箱](docs/screenshots/desktop-workspace.png)

截图为合成示例。[查看手机账号管理](docs/screenshots/mobile-accounts.png) · [查看手机写信](docs/screenshots/mobile-compose.png)

## 现在能做什么

- 在同一浏览器连接最多 **10 个邮箱**，随时添加、切换或移除。
- 「所有收件箱」按账号标明来源，每个邮箱汇总最近 60 封，翻页使用当前标签页的快照。查看更早邮件或搜索，请展开账号并选择文件夹，按需翻页。
- 手机从「信箱」进入，返回列表保留阅读位置。写信前明确选择发件邮箱。桌面与手机共用同一套工作台。
- 展开邮箱才向服务商请求真实目录，归档和自定义文件夹支持按页查看历史（只读）；列表不预取正文或附件，点邮件才读正文，附件仍按需获取；安全内嵌图片滚动至附近时自动请求，复杂或无法安全验证的格式需要手动打开。
- 常见邮箱后缀可自动识别；企业自定义域名需手动选择提供商。
- 手机单邮箱可操作列表支持长按进入多选；取消最后一项自动退出，滑动不会触发选择。写信可追加、逐个移除或清空附件。
- 邮件服务商的基础邮件头与可选回复信息分开读取；扩展信息无法确认时，原文仍可阅读，暂禁可能误投的回复或草稿覆盖。共享 IMAP 兼容测试覆盖八个启用的邮箱类型及常见协议回显异常；这不是各服务商真实账户的登录验收。
- 写信内容和附件自动保存到所选邮件服务商的真实草稿箱（停止输入约 1.6 秒）；重开可保留、移除或追加附件。需要服务商支持 IMAP UIDPLUS 与可信的 APPENDUID；不支持时明确提示，原稿不被覆盖。上传临时附件分段加密、处理完清理；结果未知时保留编辑内容，不自动重写或重发。
- 网页附件流式上传，不设固定附件字节上限；显示邮件服务商 SMTP `SIZE` 公布的整封邮件上限（含编码），以实际 SMTP 接受或拒绝为准。服务端保留资源与格式保护；断线后结果不明确时禁止直接重发。

## 提供商

已内置阿里企业邮箱、QQ、网易 163 / 126、腾讯企业邮箱、Gmail、iCloud 和 Yahoo 国际版的连接设置。提供商可能要求先启用 IMAP / SMTP，或生成客户端授权码 / 应用专用密码；并非所有账户策略都允许连接。Yahoo! JAPAN 不在支持范围内。

**Outlook / Microsoft 365 需要微软 OAuth，目前没有开启，不接受微软账号密码。** 维护者已实测自有阿里企业邮箱；其他服务商请用自己有权使用的账号，在自托管实例上验收。

## 快速启动

需要 **Python 3.12+** 和 Git；应用运行不需要安装第三方 Python 包。

```sh
git clone https://github.com/Mr-YuHengLi/OpenAIGE-Mail.git
cd OpenAIGE-Mail
umask 077
export WEBMAIL_DOMAIN=mail.example.test
export WEBMAIL_DATA="$HOME/.local/state/openaige-webmail"
python3 app.py
```

把 `mail.example.test` 换成你实际配置的域名。默认监听本机回环地址，HTTP 端口 `8917`；数据目录包含 `tls/fullchain.pem` 和 `tls/privkey.pem` 时另启 HTTPS `8918`。**HTTP 仅用于本地检查，登录请走你自己配置好的 HTTPS 入口。**

<details>
<summary>Windows PowerShell</summary>

```powershell
git clone https://github.com/Mr-YuHengLi/OpenAIGE-Mail.git
Set-Location OpenAIGE-Mail
$env:WEBMAIL_DOMAIN = 'mail.example.test'
$env:WEBMAIL_DATA = "$env:LOCALAPPDATA\OpenAIGE-Mail\data"
python app.py
```

确保数据目录仅授权给运行账户；配置可信的 HTTPS 后再登录。

</details>

反向代理时，不把后端端口直接暴露到公网；由代理覆盖 `X-Forwarded-Proto`、传递准确的 `Host`；保留小型 JSON 请求的应用层限制，附件流式路径不要配置固定反代上传上限、全量请求缓冲或 POST 自动重试，超时需涵盖上传和服务商响应。请勿在日志中记录凭据、Cookie、OAuth 令牌或邮件内容。密钥、证书、会话数据和备份不要放进源码仓。

## 可选集成

- **MCP 默认关闭。** 当前仓库的可选接口只面向一个明确授权的阿里企业邮箱，且只读；不是公共代理，也不支持跨邮箱读写。自行启用时设置 `WEBMAIL_MCP_ENABLED=1`，并将 `WEBMAIL_MCP_ALIYUN_ACCOUNT` 配成自己的邮箱地址。连接端须预注册 OAuth 客户端并设置准确回调。这条旧单邮箱接口保持独立；下方新的私用工作区接口需要另外配置、本人授权，默认关闭。
- **设备端翻译。** 邮件正文不发送给翻译服务器。UTC+8 自动翻译，其他时区手动翻译；首次打开需要翻译的英文邮件时自动按需下载约 39 MB 固定同源语言包（UTC+8 自动翻译开启时；其他时区点击中文后开始），缓存后不重复下载，浏览器本地运行，标题和邮件内的文本原位翻译，原文切换可立即恢复，图片、链接和验证码保留。英文目标仅在浏览器实际提供本地英译能力时可用；不支持时保留原文并提示。支持情况取决于浏览器和设备内存。部署方式见 [浏览器翻译](docs/browser-translation.md)。旧服务端翻译请保持关闭（`WEBMAIL_LOCAL_TRANSLATION=0`、`WEBMAIL_EXTERNAL_TRANSLATION=0`）。

仓库不包含生产数据、默认密码或可共用的测试账号。

## 可选：私用 AI 多邮箱连接

[部署与权限说明](docs/private-workspace-mcp.md) · 默认关闭。添加邮箱不等于给 AI 授权。每个邮箱分别选择读取、历史、附件、写入和发信权限；发信还需要用户按封确认。新增邮箱不会继承旧授权。仅供私用和自托管，并非公共应用目录上架版本。

**私有插件 ZIP 生成器：** [自托管多邮箱连接包](integrations/self-hosted-plugin/README.md)。用户输入自己部署的 HTTPS 域名和配置的 OAuth 客户端 ID，即可离线生成专属连接包。默认只读，可明确选择写入及本人逐封审批的发信；不代表已安装、已连接或公开商店上架。

## 测试、更新和反馈

```sh
python -B -m unittest discover -q
```

`app.py` 启动时加载同目录的 `webmail.html`。替换 UI 后重启应用并做测试；不要把本机账号、数据或私有配置提交到仓库。

长驻网页从旧版本升级时，请先保存草稿后手动刷新一次。新版可在登录页或邮箱目录底部查看版本，有更新时仅提示，不自动刷新或中断写入。

欢迎到 [GitHub Issues](https://github.com/Mr-YuHengLi/OpenAIGE-Mail/issues) 提交反馈。请写版本、系统和浏览器、邮箱类型、复现步骤和预期结果。不要上传真实邮箱地址、密码、授权码、Cookie、令牌或未脱敏的邮件与附件。

## English overview

OpenAIGE-Mail is an AGPL-3.0 open-source webmail project for people who manage several personal or organization-owned email accounts, especially custom-domain users.

- **Multi-account:** up to 10 mailboxes per browser workspace; receive, browse, search, and compose using a consistent PC/mobile interface. The app loads messages and attachments on demand. Provider authentication requirements still apply.
- **Self-hosted:** run on infrastructure you control, with HTTPS and a protected data directory. See [Quick start](#快速启动). Test your own provider account and policies before relying on a deployment for important mail.
- **Local translation:** supported browsers can translate opened mail using an on-demand language bundle; the original remains accessible. Availability varies by browser/device.
- **Optional AI integration:** the [self-hosted private connector builder](integrations/self-hosted-plugin/README.md) creates an instance-specific package from your own HTTPS endpoint and configured OAuth client. Mailbox access and every send require the corresponding authorization. This is not a public ChatGPT directory listing or an official connector for third-party email providers.
- **Independent workflow workspace:** [OpenAIGE Mail Workflows](public-workflow/) is a separate first-party task/follow-up organizer with no mailbox or email-sending access. Its source is available; public store review is not submitted.

**Try it, report a real issue, or contribute:** [GitHub Issues](https://github.com/Mr-YuHengLi/OpenAIGE-Mail/issues). Please include the version, browser, provider type, reproducible steps and expected behavior. Use synthetic or redacted examples only; do not include mailbox passwords, codes, addresses, session/token data, or private messages. Feedback from real deployments helps improve provider compatibility.

## 许可证

[AGPL-3.0-only](LICENSE)。允许按许可证商用。修改后通过网络向用户提供服务时，须遵守对应源码提供义务。
