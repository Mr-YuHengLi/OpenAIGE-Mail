# 私用本地邮件翻译接线（默认关闭）

这是本地翻译接线，不包含模型、模型下载器或安装服务。没有安装并验收可信本地 worker 时，能力接口保持未就绪，邮件原文仍照常可读。不要用未审定的模型接管原文或在邮件里执行任何动作。自动与手动请求使用相同的服务端权限；所用设备的时区只是前端偏好，不是服务端授权。

## 应用接口

- `GET /api/translation/capability` 在正确 HTTPS 域名下返回 `ready`、`mode`、`target`，不返回邮箱或身份。代理不可缓存。没有可信 worker 时为 `ready:false, mode:"off"`。
- 已授权的 `/api/message` 邮件详情可返回 `translation_ref` 和 `uid_validity`。引用只适用于这份详情，不是主帐号凭据。仅符合条件的 MIME `text/plain` 正文、不超过 8192 UTF-8 字节时才可能签发；不传主题、HTML、内嵌图或附件。识别到明显登录验证码或密码时不签发，这不是对所有邮件格式的识别保证。
- `POST /api/translation/message` 使用当前浏览器工作区会话、同源与 CSRF 头、准确 `X-Webmail-Member` 和严格 JSON `{folder,uid,uid_validity,translation_ref}`，不接受客户端正文或其他字段。每次验证同会话、成员、凭据指纹、实际解析的目录与当前 UIDVALIDITY，且只对该 UID 做只读检查。结果返回前再次验证；不重新抓正文、扫历史、碰附件、标已读或发信。成功返回 `status:"translated"`、纯文本 `text`、`source:"en"`、`target:"zh-Hans"`；非英文返回 `status:"not_needed"`。过期或失效 409，忙 429，离线 503；界面应保留原文并明确告知。
- 引用随机且服务端仅在进程内保存，最长 180 秒并主动清除。成功退出会在返回前清理该浏览器工作区的全部引用；移除邮箱或更新凭据会清理同一工作区已失效成员的引用。失败的撤销不会删引用，其他浏览器工作区不会被这次清理触及。已撤销的在途翻译不会返回译文。全局最多 48 条，每工作区最多 5 条。允许两次受限尝试，无邮件正文、请求正文、账号或译文日志、无外部回退。
- 现有 `/api/translate` 保持独立，仍按原开关和逐封明确确认，不能作为自动/本地失败回退。客户端默认自动条件只检查设备时间偏移为 UTC+8（不检查 IP），其他时区仅用户主动操作。原文常驻可查，误译时以原文为准。

## 独立服务接口

`WEBMAIL_LOCAL_TRANSLATION=1` 只是应用开关，默认关闭。应用只使用 Linux 固定 UNIX socket `/run/openaige-mail-translate/translate.sock`，不从参数或环境读取替代网络目的地。上级目录及套接字必须由 root 或专用 `openaige-mail-translate` 账户持有，目录不得组/其他可写，套接字不得向其他用户开放；通过受控组权限授予 Webmail 访问。应用还核对连接对端的 Linux UID。未满足时不对外发请求。不要将 socket 绑定 HTTP/TCP 或暴露到反代，worker 进程本身也应无外网权限、默认不记录正文。

每条连接一个长度前缀帧：4 字节无符号网络序 UTF-8 JSON 长度，随后 JSON；最大 24000 字节。请求 `{"v":1,"op":"health"}` / `{"v":1,"op":"translate","text":"..."}`；健康返回 `{"v":1,"status":"ready"}`；翻译返回 `{"v":1,"status":"translated","text":"..."}`，或 `{"v":1,"status":"not_needed"}`、`{"v":1,"status":"busy"}`。请求不含帐号、发件人、主题、附件、邮件编号或会话。必须由 worker 自己保持输入/输出上限、超时和短队列。应用最多 1 个在途翻译、无等待队列，worker 连接到完整结果截止 9 秒。

`python -B -X utf8 test_local_translation.py` 使用合成邮箱、HTTP 回环和假 worker 帧，覆盖权限、撤销、UIDVALIDITY 重置、目录、输入大小、过期清理、超时和本地对端校验。实际 ARM 模型准确度、负载和本机套接字组权限需环境验收；本候选没有安装模型或访问真实邮件。


## Offline worker reference

The implementation, restricted systemd examples, dependency reference and model attribution are under [translation-worker](../translation-worker/). The hosted service has passed ARM64 synthetic inference and local socket integration; self-hosted builds remain off by default. Model weights are not committed. See [model notice](../translation-worker/MODEL-NOTICE.md).
