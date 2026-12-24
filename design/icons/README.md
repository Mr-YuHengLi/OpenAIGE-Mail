# Openaige Icons · v1

一套长期维护的线性图标规范，来源为 OpenAIGE Mail 当前生产 UI（2026-12-24）。本目录是可复用的 UI 设计来源，不是新的邮箱功能。文件沿用仓库许可。

## 固定规则

- SVG 坐标：`viewBox="0 0 24 24"`；默认显示 20×20 CSS px，小型 16×16，大型 24×24。不要为某个图标单独拉伸。
- 线宽：1.7，端点与交界统一圆角；默认无填充，使用 currentColor。描边造型应在统一视觉范围内对齐。
- 操作按钮建议至少 44×44 CSS px，正文操作配可见文字；纯图标按钮要给清楚的 aria-label，装饰 SVG 本身 aria-hidden="true"。
- 同一语义复用同一名称，选中态只通过背景/文字色统一表示，不替换成另一套粗细/填充风格。危险操作用语义色并要求确认，非危险菜单不混红色。
- 默认使用项目主题色，不在 SVG 写死蓝色、黑色或绿；禁用和焦点样式由控件处理。
- PC 与 H5 使用同一个 sprite；新增图标先检查语义表，补充后更新预览和版本。特殊文档、品牌标志不冒充操作图标。

## 如何复用

将 `openaige-icons.svg`、`icons.css` 放入站点静态资源目录（同源）：

```html
<link rel="stylesheet" href="/assets/icons/icons.css">
<button class="oa-icon-button" aria-label="刷新">
  <svg class="oa-icon" viewBox="0 0 24 24" aria-hidden="true"><use href="/assets/icons/openaige-icons.svg#oa-refresh"/></svg>
</button>
```

直接打开 `preview.html` 查看同源/本地嵌入的完整图标表。现有邮箱采用同一 24×24 viewBox、1.7 线宽和 20px 导航图标；sprite 可在后续页面逐步复用，无需重新安装插件。

## 语义索引

| ID | 用途 |
|---|---|
| oa-mail | 邮件 |
| oa-inbox | 收件箱 |
| oa-sent | 发件箱 |
| oa-draft | 草稿箱 |
| oa-trash | 回收站 |
| oa-search | 搜索 |
| oa-refresh | 刷新 |
| oa-compose | 写信 |
| oa-reply | 回复 |
| oa-forward | 转发 |
| oa-clip | 附件 |
| oa-globe | 语言 |
| oa-back | 返回 |
| oa-menu | 菜单 |
| oa-check | 确认 |
| oa-x | 关闭 |
| oa-restore | 恢复 |
| oa-unread | 标未读 |
| oa-folder | 文件夹 |
| oa-note | 备忘录 |
| oa-archive | 归档 |
| oa-junk | 垃圾邮件 |
| oa-flagged | 标记 |
| oa-account | 账号 |
| oa-more | 更多 |
| oa-logout | 退出 |
| oa-file | 文件 |
| oa-save | 保存 |

注：mail 与 unread、draft 与 compose 是有意选用同样的图形，具体语义由按钮名称与 aria-label 区分，避免同类图标随意变体。备忘录图标仅表示 Notes 邮箱目录，不代表创建或编辑笔记能力。

垃圾邮件与回收站采用同系列垃圾桶轮廓：垃圾邮件内部带感叹号，回收站内部留空。二者是不同服务器目录，图标不会改变实际归属。
