# CipherRoom · 端到端加密内部网络聊天室

基于 Go + SQLite（WAL 单机零外部中间件）+ React / Vite / TypeScript 构建的端到端加密（E2EE）实时网络聊天室。

- 需求规格：[docs/spec.md](./docs/spec.md)
- 项目宪法：[docs/constitution.md](./docs/constitution.md)
- 系统设计：[docs/design.md](./docs/design.md)
- 接口与密码学契约：[docs/api-contract.md](./docs/api-contract.md)

---

## 快速开始（单二进制部署）

### 1. 构建前端并内嵌到后端单二进制（Windows PowerShell）
```powershell
# 1) 构建前端静态产物
cd web
npm install
npm run build

# 2) 复制静态产物至 Go 内嵌目录
Get-ChildItem ..\server\internal\httpapi\webdist -Exclude .gitkeep | Remove-Item -Recurse -Force
Copy-Item -Path .\dist\* -Destination ..\server\internal\httpapi\webdist\ -Recurse -Force

# 3) 编译单二进制（纯 Go，零 CGO 依赖）
cd ..\server
$env:GOARCH='amd64'; $env:CGO_ENABLED='0'
go build -o bin\chat-server.exe .\cmd\server

# 若需交叉编译 Linux x86_64 单二进制（如部署至 Ubuntu 服务器）：
# $env:GOOS='linux'; $env:GOARCH='amd64'; $env:CGO_ENABLED='0'; go build -o bin\chat-server-linux-amd64 .\cmd\server
```

### 2. 初始化超级管理员并启动服务
```powershell
$env:CHAT_DB_PATH='./data/chat.db'
$env:CHAT_LISTEN_ADDR='127.0.0.1:8080'
$env:CHAT_SERVER_PEPPER='请替换为至少32字节随机密钥'
$env:CHAT_ALLOWED_ORIGINS='http://127.0.0.1:8080,http://localhost:8080'

# 初始化首个超级管理员（幂等，已存在时不会覆盖密码）
.\bin\chat-server.exe init-admin --username admin --password 'YourStrongPassword123!'

# 启动服务（默认同时托管前端页面与 API/WebSocket）
.\bin\chat-server.exe serve
```

> **HTTPS 安全上下文提示**：浏览器原生 Web Crypto API（`window.crypto.subtle`）在非 `localhost` / `127.0.0.1` 环境下强制要求 HTTPS。内网或公网部署请前置 Caddy / Nginx 反向代理启用 TLS（并开启 WebSocket 升级转发），同时设置 `CHAT_COOKIE_SECURE=true`。

### 3. SQLite 在线热备份
```powershell
.\bin\chat-server.exe backup --out .\data\backup-chat.db
```

---

## 开发模式运行

```powershell
# 终端 1：启动 Go 后端（监听 127.0.0.1:8080）
cd server
$env:GOARCH='amd64'; $env:CGO_ENABLED='0'
go run .\cmd\server serve

# 终端 2：启动 Vite 前端（监听 http://localhost:5173，已自动代理 /api 与 WebSocket）
cd web
npm run dev
```

---

## 测试验证

```powershell
# 后端全量测试（含 SQLite WAL 并发压测、WebSocket、2 分钟撤回、封禁与集成测试）
cd server
$env:GOARCH='amd64'; $env:CGO_ENABLED='0'
go vet ./...
go test -count=1 ./...

# 前端类型检查与密码学/IndexedDB 单元测试
cd ..\web
npm run typecheck
npm test
```
