# Etool

边缘工具箱（Cloudflare Workers）。

## 部署

推送到 `main` 即自动经 GitHub Actions 部署到 Cloudflare（`.github/workflows/deploy.yml`），需在仓库 Secrets 配置：

| Secret | 说明 |
|---|---|
| `CLOUDFLARE_API_TOKEN` | 权限：Workers Scripts:Edit、Workers KV Storage:Edit、Queues:Edit、Account Settings:Read |
| `CLOUDFLARE_ACCOUNT_ID` | Cloudflare 账户 ID |

Secrets（管理员密码、SESSION_SECRET 等）存于 Worker，`keep_vars: true` 部署不清空。

本地部署：`npx wrangler deploy`。
