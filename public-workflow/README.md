# OpenAIGE Mail Workflows

产品版本：`Openaige2026December241545`。

这是独立的第一方邮件事务工作台；用户主动录入短事项标题、分类、期限和代称，生成固定结构的跟进草稿。不会连接第三方邮箱、读取或转发原始邮件、要求 AI 收集邮箱密码，或实际发送邮件。原 Webmail 和私用多邮箱 MCP 不受影响。公开 ChatGPT 商店审核尚未完成。

## 本机 / 自托管测试

Python 3.12，标准库；独立数据目录，不与 Webmail 使用同一用户或数据库。设置仅属于工作台的 HTTPS 域名、注册公共 OAuth 客户端 ID 和实际精确回调：

```sh
umask 077
export PUBLIC_WORKFLOW_ORIGIN=https://workmail.example.com
export PUBLIC_WORKFLOW_CLIENT_ID=your-registered-public-client-id
export PUBLIC_WORKFLOW_REDIRECT_URI=https://chatgpt.com/connector_platform_oauth_redirect
export PUBLIC_WORKFLOW_DATA_DIR="$HOME/.local/state/openaige-workflow"
export PUBLIC_WORKFLOW_TRUST_PROXY=1
export PUBLIC_WORKFLOW_SIGNUP_ENABLED=0
export PUBLIC_WORKFLOW_SIGNUP_CAP=100
python3 server.py seed-demo --username reviewer-demo
python3 server.py serve --port 8927
```

以上为配置示例，不是已注册的公共客户端。demo CLI 在本地显示一次生成的第一方登录凭据，保密保存，不提交到仓库或发给 AI。后端仅监听回环；反向代理必须限定准确 Host，覆写 X-Forwarded-Proto 与 X-Real-IP，限制请求体、超时，避免记录凭证。为测试保持开放注册关闭；正式开放前需审核完整的隐私、条款、支持、删除/保留及实际用户许可流程。

MCP 资源：`/mcp-workflow`；OAuth 授权码采用 PKCE S256，scope 最小化并支持撤权。实际授权回调由支持的客户端给出，必须精确设置。禁止使用真实邮箱数据作测试。

```sh
python3 -B -m unittest -q test_server test_workspace
```

合成回环测试不代表已完成真实 ChatGPT 联机、审查或公开目录上架。AGPL-3.0-only（沿用仓库许可证）。
