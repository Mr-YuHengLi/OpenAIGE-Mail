# Openaige Webmail

可自托管的多提供商 Webmail，使用 Python 标准库。一个浏览器可独立添加最多四个邮箱、切换账户及查看合并收件箱；合并视图每个账户最多取最近 60 封，不等于跨历史全量搜索。每个邮箱仍由对应服务商处理认证、收发和储存。本仓库不包含生产站点域名、邮箱、数据库、密钥、证书或部署脚本。

## 本地启动

需要 Python 3.12+。没有第三方包。Linux/macOS 示例：

    umask 077
    export WEBMAIL_DOMAIN=webmail.example.test
    export WEBMAIL_DATA="$HOME/.local/state/openaige-webmail"
    python3 app.py

Windows PowerShell 用 `$env:WEBMAIL_DOMAIN = 'webmail.example.test'` 和 `$env:WEBMAIL_DATA = 'C:\path\to\private-data'`。默认全部监听本机回环地址，HTTP 8917；如数据目录下有 `tls/fullchain.pem` 和 `tls/privkey.pem` 则启用 HTTPS 8918。仅应通过自行正确配置的 HTTPS 入口登录；样例域名不可直接作为公网地址。使用反代时，后端不要允许公网直达，代理必须覆盖 `X-Forwarded-Proto`、传递准确的 Host、限制请求体和超时，不记录凭据、Cookie、OAuth 令牌或邮件内容。保护数据目录和密钥，勿把数据库、备份或证书纳入源码。原生产数据及旧部署不在本示例迁移范围。

支持阿里企业邮箱、QQ、网易 163/126、腾讯企业邮箱、Gmail、iCloud、Yahoo 国际版的提供商许可方式；有些账户需要先开启 IMAP/SMTP、生成应用专用密码或授权码。Outlook/Microsoft 365 需要 OAuth，本项目尚不提供该登录方式。提供商支持受账户类型和管理员策略影响。正式使用前请在自有实例验收，不要绕过提供商验证。

## 可选服务

- MCP 默认没有路由。若自行启用，仅支持指定的一个已授权阿里企业邮箱，设置 `WEBMAIL_MCP_ENABLED=1` 与 `WEBMAIL_MCP_ALIYUN_ACCOUNT=office@example.invalid`（后者须替换为自己的账号）。它不能作为一般客户跨邮箱读取入口，也不提供写操作。连接端需配置兼容的预注册 OAuth 客户端与准确回调；部署者需独立核验授权、限流及日志。
- 外部翻译默认禁用。管理员若设置 `WEBMAIL_EXTERNAL_TRANSLATION=1`，仍仅在用户逐次同意后才向第三方翻译服务发送选中文本。不要对不适合对外分享的邮件开启。
- 没有附加默认密码或共享测试账号。测试只使用合成邮箱与本地模拟服务。

## 测试和替换界面

    python -B -m unittest -q test_multiprovider test_provider_wire test_workspace

`app.py` 启动时读取同目录的 `webmail.html`。更新 UI 只替换该文件并重启、自测，不需要重新嵌入 Python；务必先检查没有私有域名、数据和凭据。本项目不附带生产部署资料。

## License / 许可证

Licensed under [GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0-only). Commercial use is permitted under the license. Modified network deployments must comply with its corresponding-source requirements.
