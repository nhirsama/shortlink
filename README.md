# Shortlink

轻量的自建短链接服务：Go、SQLite、内嵌管理页面和二维码。创建界面需要管理员登录，公共短链接不需要登录。

## 本地运行

需要 Go 1.24 或更高版本。复制环境变量示例并修改密钥：

```bash
cp .env.example .env
set -a
. ./.env
set +a
go run ./cmd/server
```

打开 <http://127.0.0.1:8080>，使用 `ADMIN_USERNAME` 和 `ADMIN_PASSWORD` 登录。

生产环境至少需要替换：

- `ADMIN_PASSWORD`
- `SESSION_SECRET`
- `SHORT_CODE_SECRET`
- `PUBLIC_BASE_URL`

`PUBLIC_BASE_URL` 应填写用户实际访问的短域名（例如 CNAME 指向源站的 A 域名），不要填写内部源站域名。这样二维码和生成的短链接都会使用正确的公开域名。

生成随机密钥示例：

```bash
openssl rand -base64 32
```

## API

除公共跳转外，API 都需要管理员 Cookie：

```text
POST   /api/links
GET    /api/links
GET    /api/links/{code}
PUT    /api/links/{code}
DELETE /api/links/{code}
GET    /api/links/{code}/qr.png
```

创建：

```bash
curl -b cookie.txt -c cookie.txt -X POST http://127.0.0.1:8080/api/links \
  -H 'Content-Type: application/json' \
  -d '{"target_url":"https://example.com/article"}'
```

短码由 `HMAC-SHA256(SHORT_CODE_SECRET, 自增 ID + 碰撞序号)` 映射为 8 位 Base62 字符。目标地址修改后短码不变。

## Cloudflare

应用已经为公开跳转设置了 Cloudflare 专用缓存响应头：

- 浏览器使用 `Cache-Control: no-cache`，修改后会重新验证
- Cloudflare 边缘默认缓存 `CF_EDGE_TTL`（默认 5 分钟）
- `stale-while-revalidate=30` 避免热点链接在过期瞬间回源
- 管理页面、登录、API 和二维码全部 `no-store`

在 Cloudflare Cache Rules 中创建一条规则：

```text
条件：目标主机等于短链接域名
操作：Eligible for cache
Edge TTL：Respect origin cache-control headers
```

不要使用“忽略所有源站缓存控制”的 Edge TTL，否则会把管理页面缓存到公共边缘。应用返回的 `/`、`/login` 和 `/api/*` 都是 `no-store`。

需要更新或删除链接后立即清理边缘缓存时，配置：

```text
CLOUDFLARE_ZONE_ID=...
CLOUDFLARE_API_TOKEN=...
```

Token 只需要该 Zone 的 `Cache Purge` 权限。应用会调用精确 URL 清理，不会清空整个 Zone。未配置时仍会等待边缘 TTL 自然过期。

## 部署

可以用单个二进制运行，并把 `data/` 持久化。Caddy 反向代理示例见 `Caddyfile.example`，它负责 HTTPS，Go 服务只监听本地端口。

Docker 构建：

```bash
docker build -t shortlink .
docker run --rm -p 8080:8080 -v "$PWD/data:/app/data" --env-file .env shortlink
```

Docker Compose：

```bash
cp .env.example .env
# 修改 .env 中的域名、密码和密钥
docker compose up -d --build
```

服务发布到宿主机的 `8080` 端口，SQLite 数据保存在名为 `shortlink-data` 的 Docker 卷中。

仓库内的 `.github/workflows/docker.yml` 会在推送 `main`、推送 `v*` 版本标签或手动触发时，构建 `linux/amd64` 和 `linux/arm64` 镜像并上传到：

```text
ghcr.io/<GitHub 用户或组织>/<仓库名>
```

`main` 分支生成 `main` 和 `latest` 标签，`v1.2.3` 标签会生成 `1.2.3`、`1.2`、`latest` 等标签。私有镜像需要使用前先执行 `docker login ghcr.io`。

SQLite 使用 WAL 模式，备份时建议短暂停止服务后复制 `data/links.db`，或使用 SQLite 的在线备份工具。
