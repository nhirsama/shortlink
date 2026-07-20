# Shortlink

一个自托管的短链接管理台：Go、SQLite、角色权限、Cloudflare Turnstile、域名管理和前端二维码生成。公共跳转不需要登录；管理台支持注册用户和管理员分级操作。

## 快速开始

需要 Go 1.24 或更高版本。复制环境变量示例并替换管理员密码、两组签名密钥和 Turnstile 配置；仅本地调试可将 `TURNSTILE_REQUIRED` 改为 `false`：

```bash
cp .env.example .env
set -a
. ./.env
set +a
go run ./cmd/server
```

打开 `http://127.0.0.1:8080/login`。首次启动会把 `ADMIN_USERNAME`/`ADMIN_PASSWORD` 写入数据库作为管理员引导账号。登录后在“域名”页添加一个或多个实际访问域名，再创建短链接。

`PUBLIC_BASE_URL` 已不再是运行时必需项。它只作为旧版本数据库迁移时的可选一次性归属地址；新部署可以留空。短链接地址始终来自数据库里的域名记录，不接受请求 `Host` 头拼接。

生产环境至少需要替换：

- `ADMIN_PASSWORD`（12 到 128 字节）
- `SESSION_SECRET`
- `SHORT_CODE_SECRET`
- `TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY`

## 注册与 Turnstile

管理员可以在“设置”中关闭公开注册。注册和每次新建短链接都必须通过 Cloudflare Turnstile；编辑、删除和域名管理不重复挑战。服务端默认要求配置密钥，并向 Cloudflare Siteverify 严格检查 `success`、`action` 和 hostname：

```text
TURNSTILE_REQUIRED=true
TURNSTILE_SITE_KEY=...
TURNSTILE_SECRET_KEY=...
```

未设置主域名时，服务端接受 Siteverify 返回的任意合法 hostname，便于完成首次部署；设置主域名后会自动且动态地只接受该主域名，无需环境变量或重启。只有本地开发可以显式设置 `TURNSTILE_REQUIRED=false` 使用 noop 验证器；默认值 `true` 会在密钥缺失时拒绝启动，避免部署漏配后静默绕过。JSON Content-Type 会在服务端校验，不能只绕过前端控件。

## 恶意链接防护

创建短链接、修改目标地址或重新启用链接时，服务端会在写入数据库前检查目标 URL。默认启用本地策略，阻止本机、局域网、链路本地、内部主机地址，以及管理员在“设置 → 恶意链接防护”中维护的域名列表。域名列表会同时匹配该域名和所有子域名。

外部信誉源在“设置 → 恶意链接防护”中配置。Google Safe Browsing 使用管理界面保存的 API 密钥；URLhaus 当前 Community API 的 `/v1/url/` 查询也要求免费的 `Auth-Key`，两种密钥都只写不读，接口仅返回是否已经配置。URLhaus 需要先配置 Auth-Key 才能启用。配置修改后会立即重建检查器，无需重启服务。

启用后，目标 URL 会发送给对应信誉服务。Google Safe Browsing 和 URLhaus 会并行检查，任一来源确认存在恶意软件、钓鱼、社会工程或其他已知威胁时，接口返回 `422 unsafe_url` 且不会写入。外部检查服务异常时默认返回 `503 url_safety_unavailable`；管理员可以选择 fail-open。关闭外部供应商不会关闭本地策略，除非在设置中停用整个恶意链接防护模块。

## 域名、角色与短链

内置 `admin` 和 `user` 两个角色，底层使用 `roles`、`permissions`、`role_permissions` 表及 `Actor.HasPermission` 接口。Store 已提供按角色创建用户、切换角色并使旧会话失效的入口，域名也保留 `required_permission`，后续增加角色无需改变会话格式或链接表结构。

- 普通用户只能查看和修改自己的链接，只能选择“所有用户”域名。
- 管理员可以管理全部链接、使用管理员域名、创建永久链接，并拥有域名和设置管理权限。
- 普通用户有效期为 1 到 365 天；管理员可以选择同样的天数或“永久”。过期链接立即返回 410，后台按“设置”中的本地小时每天清理一次。
- 删除域名是软删除。管理台会显示受影响链接数量并要求二次确认；链接不会被删除，而会显示“域名失效”，用户可编辑切换到其他可用域名或删除链接。
- 跳转按规范化的 `Host + code` 查询，未知域名不会解析已有短码。

管理员可以在域名编辑框中把一个启用域名设为主域名。主域名提供登录、注册、管理台和 API；其他域名只响应绑定在该域名上的有效短码，访问其他路径会显示带“返回主域名”按钮的 404 页面。切换主域名只修改 `domains.is_primary`，不会修改任何链接的 `domain_id` 或公开 URL。删除主域名时会自动选择 ID 最小的其他启用域名作为替代；没有可用域名时回到未设置主域名状态，便于管理员重新配置。

## 数据库设置

以下运行参数保存在 `app_settings`，管理员可在“设置”页修改，不需要重启：

```text
registration_enabled
rate_limit_global_per_minute
rate_limit_login_per_minute
rate_limit_register_per_hour
rate_limit_link_create_per_minute
rate_limit_write_per_minute
cleanup_hour
cloudflare_edge_ttl_seconds
proxy_route_allowed_cidrs
url_safety_enabled
url_safety_fail_closed
url_safety_block_private_hosts
url_safety_blocked_hosts
url_safety_google_api_key
url_safety_urlhaus_enabled
url_safety_urlhaus_auth_key
```

`url_safety_google_api_key` 和 `url_safety_urlhaus_auth_key` 仅接受写入；读取设置时分别使用 `url_safety_google_api_key_configured` 和 `url_safety_urlhaus_auth_key_configured` 表示密钥状态，不返回明文。

限速按客户端 IP、用户和接口类别使用并发安全 token bucket；达到限制返回 `429` 和 `Retry-After`。客户端 IP 默认只使用 TCP 对端地址，只有 `TRUSTED_PROXY_CIDRS` 中的反向代理才能提供 `X-Forwarded-For`。不要直接信任用户提交的 `CF-Connecting-IP`。

## API

登录 Cookie 需要用于管理 API。写入 API 必须使用 `Content-Type: application/json`；服务端不校验 `Origin` 或 `Sec-Fetch-Site`。

```text
POST   /register
POST   /login
GET    /api/domains
POST   /api/links
GET    /api/links?page=1&page_size=20&search=&domain_id=&status=
GET    /api/links/{code}
PUT    /api/links/{code}
DELETE /api/links/{code}
GET    /api/links/{code}/qr.png
GET    /api/admin/domains
POST   /api/admin/domains
PUT    /api/admin/domains/{id}
DELETE /api/admin/domains/{id}
GET    /api/admin/settings
PUT    /api/admin/settings
```

域名创建和更新请求使用 `is_primary: true` 设置主域名；数据库唯一索引保证同一时间最多只有一个未删除的主域名。

创建请求示例（普通用户）：

```bash
curl -b cookie.txt -c cookie.txt -X POST http://127.0.0.1:8080/api/links \\
  -H 'Content-Type: application/json' \\
  -d '{"target_url":"https://example.com/article","domain_id":2,"expires_in_days":30,"turnstile_token":"..."}'
```

管理员永久链接把 `expires_in_days` 换成 `permanent:true`。短码仍由 `HMAC-SHA256(SHORT_CODE_SECRET, 自增 ID + 碰撞序号)` 映射为 8 位 Base62 字符。

## 二维码

管理台默认使用本地锁版本的 `qr-code-styling` 在浏览器生成二维码，不把短链接内容发给额外服务。内置经典、圆角、点阵和品牌蓝四种样式，可下载 PNG 或 SVG；后端 `/qr.png` 保留为无 JavaScript/API 回退。

## Cloudflare 缓存清理

为精确清理更新、删除和域名删除后的旧地址，设置：

```text
CLOUDFLARE_API_TOKEN=...
```

每个域名在管理台保存自己的 Zone ID；Token 只需要对应 Zone 的 Cache Purge 权限。应用会分批提交精确 URL，并检查 Cloudflare JSON 响应中的 `success`。未配置 Token 或域名 Zone ID 时会等待数据库设置的边缘 TTL 自然过期。

## 部署

可以用单个二进制运行，并持久化 `data/links.db`。Docker：

```bash
docker build -t shortlink .
docker run --rm -p 8080:8080 -v "$PWD/data:/app/data" --env-file .env shortlink
```

反向代理负责 HTTPS、连接数和带宽级限制；Go 进程同时提供接口级限速。SQLite 使用 WAL，备份时建议短暂停止服务后复制数据库，或使用 SQLite 在线备份工具。

### 经主域名回源自定义域名

自定义域名必须由 Caddy 再经过 Cloudflare 主域名回源时，把原始域名写入内部路径，让 Cloudflare 的默认缓存键按域名隔离：

```caddyfile
rewrite * /_shortlink_proxy/{http.request.host}{uri}
reverse_proxy https://main.example.com {
    header_up Host main.example.com
}
```

例如公开请求 `https://go.example.net/AbCd1234` 会以 `https://main.example.com/_shortlink_proxy/go.example.net/AbCd1234` 回源，但浏览器地址不会变化。管理员需要在“设置 → 边缘缓存 → 可信回源代理”中填写 Caddy 对 Cloudflare 的公网出口 IP，例如 `203.0.113.10/32`。空白名单会禁用整个内部路径。

应用会先校验内部路径的请求来源，再把请求的 `Host` 和路径恢复为原始自定义域名请求，然后进入正常路由；短链、404 页面、`/static/` 资源和 `/favicon.ico` 因此使用同一套处理流程。拒绝访问时日志中的 `proxy route denied` 会带有 `reason`、TCP 对端地址和 Cloudflare 转发地址，便于核对两层可信代理配置。

`TRUSTED_PROXY_CIDRS` 至少填写直接连接 Go 服务的 `cloudflared` 地址或 Docker 子网，例如 `127.0.0.1/32`。如果需要沿 `X-Forwarded-For` 继续取得 Caddy 前面的真实访客 IP，也把 Caddy 出口 IP 加入该环境变量。数据库白名单仍必须单独填写 Caddy 出口 IP，它控制的是内部路径访问权限。

Cloudflare 主域名 Zone 还需要：

- WAF 自定义规则：当路径以 `/_shortlink_proxy/` 开头且 `ip.src` 不在 Caddy 出口 IP 集合中时阻止请求。示例表达式为 `starts_with(http.request.uri.path, "/_shortlink_proxy/") and not ip.src in {203.0.113.10}`。WAF 在缓存前执行，防止非可信来源直接读取已缓存响应。
- Cache Rule：匹配 `starts_with(http.request.uri.path, "/_shortlink_proxy/")`，设置 Eligible for cache，并遵循源站的 `Cloudflare-CDN-Cache-Control`。完整路径包含原始域名，不同域名不会共用缓存键。

主域名记录中的 Cloudflare Zone ID 用于更新、删除链接或域名时精确清理内部缓存 URL。部署该版本后应先清理一次主域名 Zone 的旧缓存。

## 检查

```bash
GOCACHE=/tmp/shortlink-gocache go test ./...
GOCACHE=/tmp/shortlink-gocache go test -race ./...
go vet ./...
```
