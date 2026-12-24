# OpenAIGE 多邮箱：自托管私有连接包

此目录用于为**你自己部署的 OpenAIGE Mail** 生成一个私有 MCP 插件 ZIP，默认只读，可明确选择额外读写功能。它不是 ChatGPT 公开应用商店版本，也不会自动部署邮箱服务器、替你登录或完成授权。

- 生成器包版本：`1.0.1`（严格 SemVer）
- 对应产品版本：`Openaige2026December241510`
- 许可：与本仓库相同，AGPL-3.0。
- 运行生成器仅需 Python 3.9+ 标准库，不付费、不访问网络、不需要邮箱密码或令牌。

## 1. 准备自己的实例

先按仓库 Webmail 自托管方式部署，配置属于自己的公网 HTTPS 域名和证书。通过你自己的 Webmail 页面添加并验证需要使用的邮箱。该项目仍为私有工作区连接，并非开放多租户邮箱服务。

为你的实例配置一个独立 OAuth **公共客户端 ID**（不是密钥）。选择支持私有 MCP/插件导入的客户端，在其设置中查看真实回调 URI。当前服务器仅接受：

- `https://chatgpt.com/connector_platform_oauth_redirect`
- `https://chatgpt.com/connector/oauth/<实际客户端生成的编号>`（必须使用真实完整值，不是占位文本）

在自己的服务器进程环境中配置以下项；下面是配置名称与示例值，**不要直接覆盖正在服务的现有私有授权配置**：

```text
WORKSPACE_MAIL_MCP_ENABLED=1
WORKSPACE_MAIL_MCP_CLIENT_ID=your-own-client-id
WORKSPACE_MAIL_MCP_REDIRECT_URI=https://chatgpt.com/connector_platform_oauth_redirect
WORKSPACE_MAIL_MCP_ACCOUNTS=<你自己的邮箱地址，逗号分隔，1至10个小写地址>
WORKSPACE_MAIL_MCP_WRITE_ENABLED=0
WORKSPACE_MAIL_MCP_SEND_ENABLED=0
WORKSPACE_MAIL_NATIVE_READ_ENABLED=0
WORKSPACE_MAIL_NATIVE_ACTIONS_ENABLED=0
```

邮箱白名单仅留在你自己的服务器配置中，不进入 ZIP。服务端环境变量 `WEBMAIL_DOMAIN` 必须与 HTTPS 主机名一致。新部署默认使用上面的只读配置；如果明确选择下方读写/发送选项，生成器打印对应的服务器开关。不要把只读包指向已启用写入/发送的实例。

实例需要以下真实端点，生成器不会探测网络，也不会自行配置域名：

| 用途 | 自己的 HTTPS 域名后路径 |
| --- | --- |
| MCP Streamable HTTP | `/mcp-workspace-mail` |
| OAuth 授权 | `/mail-workspace-oauth/authorize` |
| OAuth token | `/mail-workspace-oauth/token` |
| OAuth 撤销 | `/mail-workspace-oauth/revoke` |
| 资源元数据 | `/.well-known/oauth-protected-resource/mcp-workspace-mail` |
| 授权服务器元数据 | `/.well-known/oauth-authorization-server/mail-workspace-oauth` |

固定注册客户端，授权码及 PKCE S256，token endpoint auth method 为 none，不需要客户端密钥。服务器严格比较配置回调 URI；如客户端返回其他回调格式，当前实现不支持，请勿放宽回调校验。

## 2. 生成自己的 ZIP

替换域名、客户端 ID 和回调。下例的域名只是语法示例，不是已连接的服务。

```sh
python build.py --origin https://mail.example.com \
  --client-id your-own-client-id \
  --callback https://chatgpt.com/connector_platform_oauth_redirect \
  --output openaige-mail-reader.zip
```

Windows PowerShell 使用单行命令：

```powershell
python build.py --origin https://mail.example.com --client-id your-own-client-id --callback https://chatgpt.com/connector_platform_oauth_redirect --output openaige-mail-reader.zip
```

默认请求 `mail.read`。如确实需要目录和历史读取，可加 `--history`；如需要附件元数据及允许的小型文本附件，可加 `--attachments`。不支持批量拉取附件或读取任意二进制附件。

如需写入功能，明确添加 `--write`：只支持本地临时文字草稿/回复和指定单封邮件的已读或未读状态，不会直接写入服务商草稿箱，也不包含删除。
如果还需要发信，必须同时添加 `--write --send`：只允许单个收件人、待审查草稿，先由本人在 Webmail 页面确认完全一致的发件账号、收件人、主题和正文，然后才允许提交。发信结果不确定时不得自动重试。这不是自动发信授权。

生成器校验输入 URL 语法、客户端 ID 和回调白名单，生成一个只含 `plugin.json`、`mcp.json`、引用图标的 ZIP，打印 SHA-256 和服务器非密钥配置项。相同配置重复生成到不同新路径，ZIP 内容完全一致；不会覆盖已有文件。生成器不进行 DNS、TLS、网络或账号验证，因此语法通过不代表实例已可达。

## 3. 本人安装与授权（不是公开上架）

在你使用的、支持私有插件 ZIP 或远程 MCP/OAuth 配置的 ChatGPT/Codex 客户端中，使用客户端提供的真实导入或连接入口操作。支持范围可能因客户端、账号计划、组织策略、地区和平台版本而异，尤其手机不保证独立安装。若客户端不支持私有 ZIP/静态 OAuth client 配置，当前不能通过该客户端安装，请使用受支持的正规连接流程；不绕过权限限制。

连接时使用自己的 HTTPS MCP URL，并在正式登录/授权页选择允许的邮箱。客户端不得向聊天上传邮箱密码、授权码或 OAuth token。服务端已有邮箱白名单，并逐邮箱授权读权限。撤销授权后客户端访问应失效。包内不含邮箱账号密码、客户端密钥、Bearer token、固定所有者域名或私人应用绑定。

本包使用 OpenAI 已记录的 [Agent Plugins 宿主扩展 OAuth 配置](https://developers.openai.com/plugins/build/plugins#oauth-configuration-reference)（`extensions.com.openai.auth`）。通用 Agent Plugins 核心 schema 的严格校验器可能不认识该厂商扩展；请使用明确支持该扩展、静态 OAuth client 和私有连接的客户端。不能以 ZIP 生成成功推断安装成功或公开目录通过。

### 真实能力与边界

- `get_profile` / `list_mailboxes`：仅已授权工作区和邮箱。
- `list_mail`、`search_mail`、`read_mail`：选定邮箱、分页读取/查找及单封读取，不标记已读。
- 目录、历史和附件读取需额外授权，服务端限制范围和大小；授权相关内容受服务端过滤。现有过滤**不是**对任意敏感邮件的完备公开合规保证。
- 默认无写入或发送权限。不要将默认只读包设置到已启用写入/发信的实例。
- 仅显式 `--write` 才请求 `mail.write`，工具为 `create_draft`、`prepare_reply`、`set_read`。草稿是私有临时文字草稿，不会自动发送或写入上游服务商草稿箱。
- 仅显式 `--write --send` 才请求 `mail.send`，对应 `request_send_review`、`send_approved`、`send_status`。必须由邮箱所有者在 Webmail 对该封草稿逐封审批；拒绝、过期、内容变化、撤销授权皆不得发送；无批量发送或自动重试。
- 无删除、任意邮箱添加或凭据管理工具；不包含固定机主的 native 私有连接。账号凭据仍只在你自己的 Webmail 登录处理，不要通过 AI 工具输入。

此包是公开 AGPL 源码中用于用户自建实例的生成工具，不是公开商店提交材料。现有第三方邮箱桥接和敏感数据处理需要独立的平台合规评估；不承诺公开上架、所有用户可安装或服务商费用为零。

## 合成测试

```sh
python -m unittest -v test_build
```

测试不联网、不调用真实邮箱。它只验证生成器参数、归档内容、OAuth 配置形状和可复现性。部署后需使用自身测试邮箱在实际客户端验证授权、读取和撤销；不要使用真实客户邮件做公开演示。
