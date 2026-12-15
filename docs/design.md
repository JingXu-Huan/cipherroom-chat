# 网络聊天室系统设计文档（Design Document）

> **文档版本**：v1.0  
> **上游依据**：[需求规格说明书 (spec.md)](./spec.md) · [项目宪法 (constitution.md)](./constitution.md)  
> **技术栈**：Go 后端（高并发 WebSocket） + React / Vite / TypeScript 前端 + SQLite（WAL 单机持久化） + 进程内实时状态

---

## 1. 系统概览与总体架构

### 1.1 设计目标
在**零外部中间件**（无 Redis、无独立数据库服务、无第三方验证服务）的单机部署前提下，构建一款面向内部使用、高并发、低延迟且默认**端到端加密（E2EE）**的网络聊天室，完整覆盖账号认证与防爬、好友与群组、单聊与群聊、超管封禁治理、消息已读、2 分钟撤回及纯文字/Emoji 通信需求。

### 1.2 总体架构图

```mermaid
flowchart LR
    subgraph Client["前端 SPA (React + Vite + TypeScript)"]
        UI["UI 视图层 (聊天 / 通讯录 / 群组 / 超管)"]
        Store["状态管理 (Zustand)"]
        Worker["Crypto Web Worker (X25519 / Ed25519 / AES-GCM / Argon2id)"]
        IDB["IndexedDB (本地私钥 / 解密缓存 / 同步游标)"]
        UI --> Store
        Store <--> Worker
        Worker <--> IDB
    end

    subgraph Server["单机 Go 服务二进制 (内嵌前端静态资源)"]
        MW["安全中间件 (限流 / 反爬挑战 / 鉴权 / 封禁拦截)"]
        REST["HTTP REST Handler (命令与查询)"]
        WSHub["WebSocket Hub (进程内在线连接管理与广播)"]
        Svc["业务服务层 (Auth / Social / Chat / Key / Admin)"]
        Mem["进程内状态 (SessionCache / BannedCache / RateLimiter / ChallengeStore / TicketStore)"]
        Repo["SQLite Repository (写连接池=1, 读连接池=N)"]

        MW --> REST
        MW --> WSHub
        REST --> Svc
        WSHub <--> Svc
        Svc <--> Mem
        Svc --> Repo
    end

    subgraph Storage["本地存储"]
        SQLite[("SQLite 3 (WAL 模式, 单文件)")]
    end

    Store -- "HTTPS REST API (Cookie + JSON)" --> MW
    Store <-- "WSS 长连接 (一次性 Ticket 鉴权)" --> WSHub
    Repo --> SQLite
```

### 1.3 通信模式选型：HTTP Command/Query + WebSocket Event Push
- **HTTP REST** 承担全部写命令（注册登录、好友/群操作、发送密文消息、撤回消息、上传密钥与备份、超管封禁）与查询（拉取历史消息、离线事件同步、查询已读人员详情、申请一次性 WS Ticket）。
  - **优势**：天然复用 HTTP 限流/反爬/鉴权中间件、统一错误码与幂等重试语义清晰、避免在 WebSocket 内重复造 RPC 超时匹配轮子。
- **WebSocket（WSS）** 承担实时下行事件推送（新消息、撤回通知、已读回执、好友/群状态变化、群密钥更新、封禁踢下线）、双向心跳与高频轻量 `read.ack` 上报。
  - 即使 WebSocket 短暂断线，重连后可通过离线增量同步接口无损补齐所有消息与控制事件。

---

## 2. 认证、会话与内网轻量反爬设计

### 2.1 认证与密码学域分离（满足 Spec #1 & 宪法第一条）
为确保登录凭据不会威胁端到端加密的云端密钥备份，系统严格拆分**登录认证口令**与**密钥备份恢复口令**，且服务端全程不接触原始口令明文：

1. **客户端登录预派生**：
   - 用户注册时，客户端生成 16 字节随机 `auth_salt`，并在 Web Worker 中计算：
     `auth_verifier = Argon2id(password, "chat-auth-v1:" || auth_salt, m=32MiB, t=2, p=1)`
   - 客户端仅向服务端提交 `{ username, auth_salt, auth_verifier }`；服务端再次生成随机 `server_salt`，计算 `password_hash = Argon2id(auth_verifier, server_salt, m=64MiB, t=3, p=1)` 后存入 SQLite。
   - **登录防用户名枚举**：登录前客户端调用 `POST /api/v1/auth/params { username }` 获取 `auth_salt`。若用户名不存在，服务端返回确定性伪造盐 `HMAC-SHA256(server_pepper, "fake-salt:" || username_lower)[:16]`，响应耗时与结构保持一致，防止攻击者探测内部账号列表。
2. **注册规则**：
   - 用户名：`3~32` 字符，仅允许字母、数字、下划线与连字符；唯一性校验基于 `username_lower`（大小写不敏感）。
   - 密码：至少 8 字符（建议含字母与数字），最大 128 字符。
   - 内部使用，**不设邮箱/手机验证码**；可选通过服务端配置项 `INVITE_REGISTRATION_CODE` 开启内部统一注册口令（默认关闭，按部署需要启用）。

### 2.2 会话（Session）与 WebSocket 鉴权
鉴于单机进程内状态架构与**超管封禁即时生效**的硬需求，采用**有状态不透明 Session Token + 进程内热缓存**替代纯无状态 JWT：

- **Token 生成**：32 字节 `crypto/rand` 随机数（Base64URL 编码），写入 `HttpOnly; Secure; SameSite=Lax; Path=/` Cookie（同时接口要求前端附带自定义头 `X-Requested-With: XMLHttpRequest` 并校验 `Origin` 防止 CSRF）。
- **存储方式**：SQLite `sessions` 表仅保存 `SHA-256(token)`、用户 ID、过期时间（默认 7 天滑动续期，绝对上限 30 天）；进程内 `SessionCache` 缓存活跃 Session，校验延迟 O(1)。
- **WebSocket 一次性票据**：浏览器原生 `WebSocket` 不支持自定义 Header，直接将 Cookie/Token 放入 URL 存在日志泄露风险。客户端建立 WS 前先调用 `POST /api/v1/ws/ticket` 获取 32 字节一次性 `ws_ticket`（存入进程内 `TicketStore`，TTL = 30 秒，消费即删），再连接 `wss://<host>/api/v1/ws?ticket=<ws_ticket>`。

### 2.3 内网自洽轻量反爬体系
全部基于 Go 进程内并发安全结构实现，无需任何外部服务：

| 防护层级 | 作用范围 | 具体策略 | 内存治理 |
| --- | --- | --- | --- |
| **分级速率限制** | IP + 用户名维度 | 令牌桶/滑动窗口：注册 `3 次/小时/IP`；登录 `10 次/分钟/IP` 且 `5 次/分钟/账号`；好友申请 `20 次/小时/账号`；发消息 `30 条/10秒/账号` | 分片 Map + 每 5 分钟清理过期桶 |
| **内置图形验证码 + 轻量 PoW** | 注册强制；登录连续失败 ≥ 3 次触发 | 服务端纯 Go 生成一次性 SVG 算术/字符验证码（TTL 3 分钟，验证即销毁）；可选开启轻量 SHA-256 Hashcash PoW（16-bit 前导零，浏览器 Worker 耗时约 50~150ms） | `ChallengeStore` 容量上限保护（如 10,000 条）+ TTL 淘汰 |
| **连续失败指数退避** | 单账号登录失败 | 连续失败 5 次起临时锁定 1 分钟，后续按 `2^(n-5)` 分钟递增（上限 30 分钟）；登录成功清零 | 进程内状态，可随过期自动清理 |
| **蜜罐字段 & 搜索防爬** | 注册表单 / 用户搜索 | 注册请求保留隐藏蜜罐字段（非空直接静默限流）；用户搜索仅支持精确用户名匹配且受频率限制，禁止全量遍历 | — |

---

## 3. 端到端加密（E2EE）与云端密钥备份设计

> 满足 Spec #4 及“本地生成密钥对 + 口令派生加密云端备份”的核心方案。

### 3.1 密码学原语套件

| 用途 | 算法标准 | 前端实现 | 说明 |
| --- | --- | --- | --- |
| 身份签名（防公钥篡改） | **Ed25519** | `@noble/curves/ed25519` | 对长期协商公钥与群密钥信封签名 |
| 密钥协商（ECDH） | **X25519** | `@noble/curves/ed25519` (`x25519`) | 单聊根密钥协商与群密钥 ECIES 信封封装 |
| 密钥派生（KDF） | **HKDF-SHA256** | Web Crypto API (`crypto.subtle`) | 派生会话根密钥与每条消息独立密钥 |
| 对称加密（AEAD） | **AES-256-GCM** | Web Crypto API (`crypto.subtle`) | 96-bit 随机 Nonce，128-bit 认证标签，绑定 AAD |
| 恢复口令派生（Password KDF） | **Argon2id** | `@noble/hashes/argon2`（Web Worker 执行） | 抗 GPU/ASIC 离线暴力破解密钥备份 |
| 安全随机数 | **CSPRNG** | `crypto.getRandomValues` | 所有密钥、盐值与 Nonce 均由此生成 |

### 3.2 用户密钥体系与云端加密备份

#### 3.2.1 注册与密钥初始化流程
每个用户在首次注册时，客户端 Web Worker 在本地生成两对长期密钥：
1. **身份签名密钥对** `(IK_sign_priv, IK_sign_pub)`（Ed25519）
2. **长期密钥协商密钥对** `(IK_dh_priv, IK_dh_pub)`（X25519）
3. **公钥自签名**：`dh_pub_signature = Ed25519_Sign(IK_sign_priv, "chat-ik-dh-v1:" || user_id || ":" || key_version || ":" || IK_dh_pub)`（由注册两步原子流获取服务端分配的真实 `user_id` 后在客户端完成签名并提交，详见 3.2.2）。
4. **恢复口令与加密备份包构建**：
   - 用户设置独立的**恢复口令（Recovery Passphrase）**（支持自定义高强度口令或一键生成 24 字符高熵恢复码供离线妥善保存）。
   - 客户端生成 32 字节随机 `kdf_salt` 与 12 字节随机 `cipher_nonce`。
   - 派生密钥加密密钥：
     `KEK = Argon2id(recovery_passphrase, "chat-backup-v1:" || kdf_salt, m=64MiB, t=3, p=1, dkLen=32)`
   - 组装私钥包明文：
     ```json
     {
       "v": 1,
       "ik_sign_priv_b64": "...",
       "ik_dh_priv_b64": "...",
       "created_at": 1765690000000
     }
     ```
   - 执行 AEAD 加密：
     `encrypted_blob = AES-256-GCM(KEK, cipher_nonce, plaintext, AAD = "key-backup-v1:" || user_id || ":" || key_version)`
   - 上传公钥包（`user_keys`）与加密备份包（`user_key_backups`）至服务端；同时将私钥存入当前浏览器 **IndexedDB**。

#### 3.2.2 注册与密钥绑定原子流（消除无 `user_id` 签名鸡生蛋问题）
1. 客户端完成 `POST /api/v1/auth/register`，服务端创建账号并返回 `user_id` + 建立 Session（此时账号 `key_initialized = false`，拦截收发消息与加好友）。
2. 客户端拿到 `user_id` 后，在本地生成密钥对、绑定 `user_id` 计算 `dh_pub_signature` 与 `encrypted_blob`，立即调用 `PUT /api/v1/keys/bootstrap` 一次性原子写入 `user_keys` 与 `user_key_backups`，将账号标记为就绪。
3. 若用户在步骤 2 前意外刷新页面，重新登录后前端检测到 `key_initialized = false` 会自动引导完成密钥初始化。

#### 3.2.3 新设备登录与密钥恢复时序

```mermaid
sequenceDiagram
    actor User as 用户 (新设备)
    participant FE as 前端 (React + Worker)
    participant API as Go 后端
    participant DB as SQLite

    User->>FE: 输入用户名与登录密码
    FE->>API: POST /api/v1/auth/params {username}
    API-->>FE: {auth_salt}
    FE->>FE: Worker 计算 auth_verifier
    FE->>API: POST /api/v1/auth/login {username, auth_verifier, challenge?}
    API->>DB: 校验账号密码与封禁状态，写入 Session
    API-->>FE: 200 OK (Set-Cookie Session) + {user, has_key_backup: true}

    FE->>FE: 检查 IndexedDB 无本地私钥
    FE->>API: GET /api/v1/keys/backup
    API->>DB: 查询 user_key_backups
    API-->>FE: {encrypted_blob, kdf_salt, kdf_params, cipher_nonce, key_version}

    User->>FE: 输入恢复口令 (Recovery Passphrase)
    FE->>FE: Worker 派生 KEK 并 AES-256-GCM 解密
    alt 恢复口令正确
        FE->>FE: 校验公钥指纹与服务端 user_keys 一致，写入 IndexedDB
        FE->>API: 拉取好友公钥、群密钥信封与离线/历史消息
        FE-->>User: 解密全部历史单聊与群聊消息，进入聊天室
    else 恢复口令错误 (GCM 认证标签校验失败)
        FE-->>User: 提示恢复口令错误，允许重试或选择重置密钥对
    end
```

> **忘记恢复口令的边界处理**：因服务端零知识，遗忘恢复口令时无法找回历史私钥。系统提供显式「重置密钥对」入口（递增 `key_version` 并生成新密钥与新备份）：重置后用户可继续正常收发新消息（需好友重新确认安全指纹、群聊触发新一轮密钥分发），但此前基于旧私钥加密的历史消息在无本地备份设备上将标记为「密钥已变更，无法解密」。

#### 3.2.4 安全指纹（Safety Number）
客户端针对单聊双方计算确定性公钥指纹：
`fingerprint = SHA-256("chat-fp-v1:" || sort(pair_A_pub_bytes, pair_B_pub_bytes))`，以 12 组 5 位数字呈现，允许内部成员线下核验以防范极端情况下的中间人公钥替换。

---

### 3.3 单聊端到端加密协议

1. **公钥校验**：Alice 首次与 Bob 通信前，拉取 Bob 的 `KeyBundle`，先用 `IK_sign_pub_B` 验证 `dh_pub_signature` 合法性并本地缓存（检测对方公钥意外变更时弹窗提示）。
2. **会话根密钥派生**：
   - `shared_secret = X25519(IK_dh_priv_A, IK_dh_pub_B)`
   - `pair_info = min(userA_id, userB_id) || ":" || max(userA_id, userB_id) || ":v" || key_ver_min || ":" || key_ver_max`
   - `conv_root_key = HKDF-SHA256(ikm=shared_secret, salt="chat-dm-root-v1", info=pair_info, len=32)`
3. **每条消息独立密钥（Per-Message Key）**：
   - 发送方生成 32 字节随机 `msg_salt` 和 12 字节随机 `nonce`。
   - `msg_key = HKDF-SHA256(ikm=conv_root_key, salt=msg_salt, info="chat-dm-msg-v1:" || conversation_id || ":" || client_msg_id, len=32)`
   - 构造关联数据：`AAD = "dm:v1:" || conversation_id || ":" || sender_id || ":" || client_msg_id || ":" || sender_key_ver || ":" || peer_key_ver`
   - `ciphertext = AES-256-GCM(msg_key, nonce, plaintext_json_utf8, AAD)`
4. **发送与解密**：客户端发送 `{ client_msg_id, msg_type: "text", key_epoch: 0, ciphertext, nonce, msg_salt, key_meta }`；接收方（及发件人自己在换设备恢复后）通过同样的 ECDH + HKDF 派生完全一致的 `msg_key`，校验 AAD 与 GCM 标签后解出明文。

---

### 3.4 群聊端到端加密协议（Epoch-Based Group Keys）

群聊不采用对每人重复加密消息正文（O(N) 带宽浪费），而是采用**基于纪元的群会话对称密钥（`GK_epoch`） + 每成员 ECIES 密封信封**：

1. **群密钥信封封装（Sealed Envelope）**：
   - 分发者（建群者、群主/管理员或轮换触发者）生成 32 字节随机群密钥 `GK_epoch`。
   - 为当前群内**每一位合法成员**（含分发者自身，确保自己换设备后仍可解密历史）执行：
     - 生成一次性临时密钥对 `(eph_priv, eph_pub)`（X25519）；
     - `wrap_shared = X25519(eph_priv, member.IK_dh_pub)`；
     - `wrap_key = HKDF-SHA256(wrap_shared, salt="chat-gk-wrap-v1", info=group_id || ":" || epoch || ":" || recipient_id, len=32)`；
     - 生成 12 字节 `env_nonce`，`encrypted_gk = AES-256-GCM(wrap_key, env_nonce, GK_epoch, AAD=group_id || ":" || epoch || ":" || sender_id || ":" || recipient_id)`；
     - 使用分发者 `IK_sign_priv` 对 `(group_id, epoch, recipient_id, eph_pub, encrypted_gk, env_nonce)` 生成 Ed25519 签名 `signature`。
   - 批量提交所有成员信封至服务端，原子写入 `group_key_envelopes` 并将 `groups.current_key_epoch` 置为 `epoch`。
2. **群消息加解密**：
   - 成员先拉取自己对应的 `group_key_envelopes`，验签后用自身 `IK_dh_priv` 解出并本地缓存各纪元的 `GK_epoch`。
   - 发消息时使用最新纪元 `GK_epoch`：生成 32 字节 `msg_salt`、12 字节 `nonce`，计算 `msg_key = HKDF-SHA256(GK_epoch, msg_salt, "chat-grp-msg-v1:" || group_id || ":" || epoch || ":" || client_msg_id)`；
   - `AAD = "grp:v1:" || group_id || ":" || epoch || ":" || sender_id || ":" || client_msg_id`；
   - `ciphertext = AES-256-GCM(msg_key, nonce, plaintext_json_utf8, AAD)`。
3. **成员变动与密钥轮换机制**：
   - **新成员入群（历史隔离）**：新成员加入（直接加入或审批通过）时，服务端将群标记为 `needs_key_rotation = 1` 并广播 `group.key_rotation_required`。审批者/群主或首个发消息的在群成员客户端立即生成 `GK_{epoch+1}`，为包含新成员在内的所有当前成员封装信封并提交。**新成员收不到旧纪元信封，天然无法解密入群前的历史消息。**
   - **成员退群 / 被踢出群（离群前向保密）**：成员移出群组同时删除其成员关系、服务端立即置 `needs_key_rotation = 1` 并广播 `group.key_rotation_required`。在下一次发送群消息前（服务端在 `needs_key_rotation = 1` 时拒绝普通发消息，返回 `409 GROUP_KEY_ROTATION_REQUIRED` 驱动客户端自动先轮换密钥），客户端拉取最新在群成员列表生成 `GK_{epoch+1}`，仅分发给仍在群的成员。**被移除成员无法获取新纪元密钥，彻底无法解密离群后的任何消息。**
   - **并发轮换冲突防护**：提交新纪元信封接口携带 `expected_epoch`，服务端事务检查 `groups.current_key_epoch == expected_epoch` 且提交的 `recipient_user_id` 集合严格等于当前活跃群成员集合（防漏发或向非群成员泄露）。并发冲突返回 `409 CONFLICT`，客户端拉取最新信封重试发消息即可。

---

### 3.5 明文消息载荷与文字/Emoji 规范（满足 Spec #7）

加密前的明文统一为紧凑 UTF-8 JSON：

```json
{
  "v": 1,
  "type": "text",
  "body": "下午三点开会，记得准时到 🚀👍"
}
```

- **内容边界**：
  - `type` 当前仅允许 `"text"`（服务端对 `msg_type` 同样强制枚举校验为 `"text"`，拒绝一切未知媒体类型）。
  - 文本支持全部标准 Unicode 字符及 Emoji（包括 ZWJ 组合序列、国旗、肤色修饰符）。
  - 明文 `body` 去除首尾纯空白后不可为空；上限 **4,000 个 Unicode 码点**（约 16 KB UTF-8）；服务端限制 `ciphertext` 解码后最大 **24 KB**，阻断超长消息内存/存储攻击。
- **前端安全渲染**：
  - 严格使用 React 默认文本节点渲染，**禁止** `dangerouslySetInnerHTML`、禁止 Markdown HTML 嵌入、禁止自动渲染外链图片。
  - 集成轻量离线 Emoji 选择器（仅输出标准 Unicode Emoji 字符串，不依赖外部 CDN 图床）。

---

## 4. 核心业务领域设计

### 4.1 好友关系与单聊会话（Spec #2）
- **搜索用户**：`GET /api/v1/users/lookup?username=<exact>` 仅支持精确用户名查询，返回基础公开信息（`user_id`, `username`, `display_name`, `status`），已封禁用户禁止发起好友申请。
- **好友申请流**：
  - 状态机：`pending` → `accepted` | `rejected` | `canceled`。
  - 防止重复申请：对同一对 `(from_user_id, to_user_id)` 同一时刻最多存在一条 `pending` 申请；若对方同时已向自己发过 `pending` 申请，可直接合并通过。
  - 同意申请（单事务）：更新申请状态 → 写入 `friendships` 规范化关系 `(min_id, max_id)` → 幂等创建 `conversations (type='direct', direct_key='dm:'||min_id||':'||max_id)` 与两条 `conversation_members` 记录 → 写入同步事件并 WS 推送双方。
- **解除好友**：删除 `friendships` 记录并推送通知；保留历史单聊 `conversations` 供双方只读查阅本地历史，但服务端拦截非好友之间发送新单聊消息（返回 `403 NOT_FRIENDS`）。

### 4.2 群组管理（Spec #2）
- **群组属性**：群名称（2~40 字符）、群简介（≤200 字符）、群主 `owner_id`、入群策略 `join_policy`（`open` 直接加入 / `approval` 需审批 / `invite_only` 仅邀请）、最大人数 `max_members`（默认 200，可配置上限 500）。
- **群角色与权限矩阵**：

| 操作 | 群主 (`owner`) | 管理员 (`admin`) | 普通成员 (`member`) |
| --- | :---: | :---: | :---: |
| 发送群消息 / 已读 / 撤回本人消息 | ✅ | ✅ | ✅ |
| 邀请好友入群（`open`/`invite_only`） | ✅ | ✅ | ✅（若群策略允许） |
| 审批入群申请 | ✅ | ✅ | ❌ |
| 踢出普通成员 | ✅ | ✅ | ❌ |
| 踢出管理员 / 任命或撤销管理员 | ✅ | ❌ | ❌ |
| 修改群名、简介、入群策略 | ✅ | ✅ | ❌ |
| 转让群主 / 解散群组 | ✅ | ❌ | ❌ |
| 主动退出群组 | 需先转让或解散 | ✅ | ✅ |

- **成员变更审计与联动**：任何入群、退群、被踢均向 `conversation_events` 写入控制事件、广播 WS 推送并置 `needs_key_rotation = 1` 触发群密钥轮换。

### 4.3 消息已读机制（Spec #5）
采用 **会话级单调递增已读游标（Read Watermark）**，避免传统逐条消息建已读表导致的 `O(M × N)` 存储爆炸：

1. **核心数据**：`conversation_members` 表维护 `last_read_seq`（初始为 0）与 `last_read_at_ms`。
2. **上报规则**：
   - 前端打开会话并浏览到可见消息后，采用 300ms 防抖将当前已见最大 `seq` 通过 WS `read.ack`（或 REST `POST /api/v1/conversations/:id/read`）上报。
   - 服务端校验用户属于该会话且未封禁，以原子 SQL 更新：
     `UPDATE conversation_members SET last_read_seq = MAX(last_read_seq, ?), last_read_at_ms = ? WHERE conversation_id = ? AND user_id = ? AND ? <= (SELECT last_seq FROM conversations WHERE id = ?)`
   - 仅当 `last_read_seq` 实际前进时，向会话其他在线成员广播 `read.receipt { conversation_id, user_id, last_read_seq, read_at_ms }`，并记录事件供离线同步。
3. **展示逻辑**：
   - **单聊**：我方发送的消息满足 `msg.seq <= peer.last_read_seq` 显示「已读」，否则显示「未读」。
   - **群聊**：前端在内存维护该群所有成员的 `last_read_seq` 映射表，实时计算每条我方消息的 `read_count = count(member != sender && member.last_read_seq >= msg.seq)`，展示「`N/总人数` 已读」或「全部已读」；点击详情时可展示已读与未读成员名单（并可通过 `GET /api/v1/conversations/:id/messages/:msg_id/readers` 权威核对）。

### 4.4 2 分钟消息撤回机制（Spec #6）
- **入口**：`POST /api/v1/conversations/:id/messages/:msg_id/recall`
- **服务端权威校验（单事务原子执行）**：
  1. 当前用户处于正常状态（未封禁）、且是该会话成员（如为群聊则群未封禁，单聊则未被对方解除或允许按策略撤回——规定：只要在 2 分钟内，消息发送者即便刚被删好友仍可撤回自己刚发的未超时消息，但被封禁用户/已封禁群组不允许写操作）。
  2. `message.sender_id == current_user_id`。
  3. `message.status == 'normal'`（若已撤回，幂等返回 `200 OK`）。
  4. **严格时限校验**：`server_now_ms - message.created_at_ms <= 120_000`（严格 120 秒，以服务端写入消息时的 UTC 毫秒时间戳为准）。超时直接返回 `422 RECALL_WINDOW_EXPIRED`。
- **物理清空与通知**：
  1. 更新 `messages`：`SET status = 'recalled', ciphertext = NULL, nonce = NULL, msg_salt = NULL, key_meta_json = NULL, recalled_at_ms = ?`。
  2. 写入 `conversation_events (event_type = 'message.recalled', payload_json = ...)`，确保离线成员重连后能收到撤回指令。
  3. 立即通过 WS Hub 向该会话所有在线成员推送 `message.recalled`。
  4. 各端收到事件后，立即将内存中消息体及 IndexedDB 本地解密缓存中对应消息正文替换为撤回占位（“XXX 撤回了一条消息”），严禁继续保留原明文。

### 4.5 超级管理员与封禁治理（Spec #3）
- **超管初始化**：
  - 禁止硬编码默认密码。首次启动通过 CLI 子命令（`./chat-server init-admin --username admin` 交互输入或环境变量 `BOOTSTRAP_ADMIN_USERNAME` / `BOOTSTRAP_ADMIN_PASSWORD`）初始化首个 `system_role = 'super_admin'` 账号；超管同样可正常登录聊天室并使用专属 `/admin` 管理面板。
  - 安全保护：超管不可封禁自己，系统强制保留至少 1 个未被封禁的 `super_admin`。
- **封禁用户链路（事务 + 即时断连）**：
  1. 校验操作者为 `super_admin` 且目标非自身/非最后一个活跃超管。
  2. 事务内：更新 `users (status='banned', ban_reason, banned_until, banned_by)` → 删除 `sessions WHERE user_id = target` → 写入 `admin_audit_logs`。
  3. 事务提交后立即执行内存同步：
     - 将目标 `user_id` 写入进程内 `BannedUserCache`（附 `banned_until`）；
     - 从 `SessionCache` 驱逐该用户全部会话；
     - 调用 `WSHub.DisconnectUser(target_id, "user_banned")`：向该用户全部活跃连接发送 `system.force_disconnect` 帧后主动关闭底层 TCP/WS 连接。
  4. 效果：被封禁用户即时下线且无法再次登录或调用任何接口（返回 `403 USER_BANNED` 及封禁原因与解封时间）；其他用户向其发单聊消息或加好友时收到明确错误提示。定时到期（若设了 `banned_until`）时由校验层懒解封并同步状态。
- **封禁群组链路**：
  1. 事务内：更新 `groups (status='banned', ban_reason, banned_at, banned_by)` → 写入 `conversation_events (event_type='group.banned')` → 写入 `admin_audit_logs`。
  2. 更新进程内 `BannedGroupCache`。
  3. 通过 `WSHub` 向全部在线群成员广播 `group.banned`。
  4. 效果：群内立即阻断发消息、撤回、入群/审批、邀请、修改群信息和密钥分发（返回 `403 GROUP_BANNED`）；成员仅可只读查看本地历史消息及主动退群。超管解封群组后自动恢复并广播 `group.unbanned`。

---

## 5. 数据库设计（SQLite 单机高并发方案）

### 5.1 SQLite 并发与可靠性规范
- **驱动**：`modernc.org/sqlite`（纯 Go，零 CGO，跨平台编译单二进制）。
- **连接池隔离**：
  - **写池 (`writeDB`)**：`MaxOpenConns = 1`, `MaxIdleConns = 1`，开启事务串行化写入，从根源消除多协程并发写引发的 `SQLITE_BUSY` 锁竞争。
  - **读池 (`readDB`)**：以只读参数连接（`?_pragma=query_only(ON)`），`MaxOpenConns = max(4, runtime.NumCPU())`，与 WAL 模式配合实现高并发无阻塞读取。
- **初始化 PRAGMA**：
  ```sql
  PRAGMA journal_mode = WAL;
  PRAGMA synchronous = NORMAL;
  PRAGMA foreign_keys = ON;
  PRAGMA busy_timeout = 5000;
  PRAGMA temp_store = MEMORY;
  PRAGMA cache_size = -32000; -- 约 32MB 页缓存
  ```
- **Schema 迁移与备份**：采用嵌入式顺序 SQL 迁移文件（`migrations/0001_init.sql` ...）配合 `schema_migrations` 表自动校验执行；支持通过管理命令执行在线零停机热备份：`VACUUM INTO '/backup/chat-YYYYMMDD.db'`。

### 5.2 核心表结构（DDL 蓝图）

```sql
-- 1. 用户表
CREATE TABLE users (
    id              TEXT PRIMARY KEY,              -- UUIDv7
    username        TEXT NOT NULL,
    username_lower  TEXT NOT NULL UNIQUE,          -- 大小写不敏感唯一索引
    display_name    TEXT NOT NULL,
    auth_salt       BLOB NOT NULL,                 -- 16B 客户端预派生盐
    password_hash   TEXT NOT NULL,                 -- 服务端 Argon2id 哈希
    system_role     TEXT NOT NULL DEFAULT 'user'   CHECK (system_role IN ('user', 'super_admin')),
    key_initialized INTEGER NOT NULL DEFAULT 0,    -- 0=未初始化密钥, 1=已就绪
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'banned')),
    ban_reason      TEXT,
    banned_until_ms INTEGER,                       -- NULL 表示永久封禁
    banned_by       TEXT REFERENCES users(id),
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);

-- 2. 会话表（仅存 Token 哈希）
CREATE TABLE sessions (
    token_hash      BLOB PRIMARY KEY,              -- SHA-256(raw_token)
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip              TEXT NOT NULL,
    user_agent      TEXT NOT NULL,
    expires_at_ms   INTEGER NOT NULL,
    created_at_ms   INTEGER NOT NULL,
    last_active_ms  INTEGER NOT NULL
);
CREATE INDEX idx_sessions_user_id ON sessions(user_id);
CREATE INDEX idx_sessions_expires ON sessions(expires_at_ms);

-- 3. 用户公钥包
CREATE TABLE user_keys (
    user_id           TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    identity_sign_pub BLOB NOT NULL,               -- 32B Ed25519 公钥
    identity_dh_pub   BLOB NOT NULL,               -- 32B X25519 公钥
    dh_pub_signature  BLOB NOT NULL,               -- 64B Ed25519 自签名
    key_version       INTEGER NOT NULL DEFAULT 1,
    created_at_ms     INTEGER NOT NULL,
    updated_at_ms     INTEGER NOT NULL
);

-- 4. 用户加密私钥云端备份（服务端零明文）
CREATE TABLE user_key_backups (
    user_id         TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    encrypted_blob  BLOB NOT NULL,                 -- AES-256-GCM 密文
    cipher_nonce    BLOB NOT NULL,                 -- 12B Nonce
    kdf_alg         TEXT NOT NULL DEFAULT 'argon2id',
    kdf_salt        BLOB NOT NULL,                 -- 32B 随机盐
    kdf_params_json TEXT NOT NULL,                 -- {"m":65536,"t":3,"p":1}
    key_version     INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);

-- 5. 好友申请表
CREATE TABLE friend_requests (
    id              TEXT PRIMARY KEY,
    from_user_id    TEXT NOT NULL REFERENCES users(id),
    to_user_id      TEXT NOT NULL REFERENCES users(id),
    note            TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'rejected', 'canceled')),
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL,
    CHECK (from_user_id <> to_user_id)
);
CREATE INDEX idx_friend_req_to ON friend_requests(to_user_id, status);
CREATE UNIQUE INDEX idx_friend_req_pending_pair ON friend_requests(from_user_id, to_user_id) WHERE status = 'pending';

-- 6. 好友关系表（规范化存储：user_low < user_high）
CREATE TABLE friendships (
    user_low_id     TEXT NOT NULL REFERENCES users(id),
    user_high_id    TEXT NOT NULL REFERENCES users(id),
    created_at_ms   INTEGER NOT NULL,
    PRIMARY KEY (user_low_id, user_high_id),
    CHECK (user_low_id < user_high_id)
);
CREATE INDEX idx_friendships_high ON friendships(user_high_id);

-- 7. 统一会话表（单聊 & 群聊）
CREATE TABLE conversations (
    id              TEXT PRIMARY KEY,              -- UUIDv7
    type            TEXT NOT NULL CHECK (type IN ('direct', 'group')),
    direct_key      TEXT UNIQUE,                   -- 单聊时为 'dm:<low>:<high>'，群聊为 NULL
    last_seq        INTEGER NOT NULL DEFAULT 0,    -- 严格单调递增消息序号
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);

-- 8. 群组扩展表（与 conversations 1:1 共享主键）
CREATE TABLE groups (
    conversation_id    TEXT PRIMARY KEY REFERENCES conversations(id) ON DELETE CASCADE,
    name               TEXT NOT NULL,
    description        TEXT NOT NULL DEFAULT '',
    owner_id           TEXT NOT NULL REFERENCES users(id),
    join_policy        TEXT NOT NULL DEFAULT 'approval' CHECK (join_policy IN ('open', 'approval', 'invite_only')),
    max_members        INTEGER NOT NULL DEFAULT 200,
    current_key_epoch  INTEGER NOT NULL DEFAULT 0,
    needs_key_rotation INTEGER NOT NULL DEFAULT 1, -- 成员变动后置 1，轮换完成后置 0
    status             TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'banned', 'disbanded')),
    ban_reason         TEXT,
    banned_at_ms       INTEGER,
    banned_by          TEXT REFERENCES users(id),
    created_at_ms      INTEGER NOT NULL,
    updated_at_ms      INTEGER NOT NULL
);

-- 9. 群组入群申请表
CREATE TABLE group_join_requests (
    id              TEXT PRIMARY KEY,
    group_id        TEXT NOT NULL REFERENCES groups(conversation_id) ON DELETE CASCADE,
    user_id         TEXT NOT NULL REFERENCES users(id),
    inviter_id      TEXT REFERENCES users(id),
    note            TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'rejected')),
    reviewed_by     TEXT REFERENCES users(id),
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);
CREATE UNIQUE INDEX idx_grp_join_pending ON group_join_requests(group_id, user_id) WHERE status = 'pending';

-- 10. 会话成员与已读游标表
CREATE TABLE conversation_members (
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    user_id         TEXT NOT NULL REFERENCES users(id),
    role            TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'admin', 'member')),
    last_read_seq   INTEGER NOT NULL DEFAULT 0,
    last_read_at_ms INTEGER,
    joined_at_ms    INTEGER NOT NULL,
    PRIMARY KEY (conversation_id, user_id)
);
CREATE INDEX idx_conv_members_user ON conversation_members(user_id);

-- 11. 群密钥密封信封表（每成员 × 每纪元一条）
CREATE TABLE group_key_envelopes (
    group_id              TEXT NOT NULL REFERENCES groups(conversation_id) ON DELETE CASCADE,
    key_epoch             INTEGER NOT NULL,
    recipient_user_id     TEXT NOT NULL REFERENCES users(id),
    recipient_key_version INTEGER NOT NULL DEFAULT 1, -- 接收方当时公钥版本，便于重置密钥后快速识别
    sender_user_id        TEXT NOT NULL REFERENCES users(id),
    ephemeral_pub         BLOB NOT NULL,              -- 32B 临时 X25519 公钥
    encrypted_group_key   BLOB NOT NULL,              -- AES-256-GCM 密文
    nonce                 BLOB NOT NULL,              -- 12B Nonce
    signature             BLOB NOT NULL,              -- 64B Ed25519 签名
    created_at_ms         INTEGER NOT NULL,
    PRIMARY KEY (group_id, key_epoch, recipient_user_id)
);
CREATE INDEX idx_gk_env_recipient ON group_key_envelopes(recipient_user_id, group_id, key_epoch);

-- 12. 端到端加密消息表（仅存密文，绝无明文）
CREATE TABLE messages (
    id              TEXT PRIMARY KEY,              -- UUIDv7
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    seq             INTEGER NOT NULL,              -- 会话内严格递增
    client_msg_id   TEXT NOT NULL,                 -- 客户端幂等键
    sender_id       TEXT NOT NULL REFERENCES users(id),
    msg_type        TEXT NOT NULL DEFAULT 'text' CHECK (msg_type IN ('text')),
    key_epoch       INTEGER NOT NULL DEFAULT 0,    -- 单聊为 0，群聊对应 GK_epoch
    key_meta_json   TEXT,                          -- 单聊记录双方 key_version，撤回时清空
    ciphertext      BLOB,                          -- AES-256-GCM 密文，撤回后物理置 NULL
    nonce           BLOB,                          -- 12B Nonce，撤回后物理置 NULL
    msg_salt        BLOB,                          -- 32B 消息级盐，撤回后物理置 NULL
    status          TEXT NOT NULL DEFAULT 'normal' CHECK (status IN ('normal', 'recalled')),
    created_at_ms   INTEGER NOT NULL,              -- 服务端权威时间戳（2分钟撤回唯一依据）
    recalled_at_ms  INTEGER,
    UNIQUE (conversation_id, seq),
    UNIQUE (conversation_id, sender_id, client_msg_id)
);
CREATE INDEX idx_messages_conv_seq ON messages(conversation_id, seq DESC);

-- 13. 会话控制事件日志表（支撑离线同步：撤回、已读、群变更、群封禁）
CREATE TABLE conversation_events (
    event_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    event_type      TEXT NOT NULL,                 -- message.recalled | read.receipt | group.member_changed | group.key_rotated | group.banned | group.unbanned
    payload_json    TEXT NOT NULL,
    created_at_ms   INTEGER NOT NULL
);
CREATE INDEX idx_conv_events_conv ON conversation_events(conversation_id, event_id);

-- 14. 超级管理员审计日志表
CREATE TABLE admin_audit_logs (
    id              TEXT PRIMARY KEY,
    admin_id        TEXT NOT NULL REFERENCES users(id),
    action          TEXT NOT NULL,                 -- ban_user | unban_user | ban_group | unban_group
    target_type     TEXT NOT NULL CHECK (target_type IN ('user', 'group')),
    target_id       TEXT NOT NULL,
    reason          TEXT NOT NULL DEFAULT '',
    metadata_json   TEXT NOT NULL DEFAULT '{}',
    created_at_ms   INTEGER NOT NULL
);
CREATE INDEX idx_audit_created ON admin_audit_logs(created_at_ms DESC);
```

---

## 6. REST API 与 WebSocket 通信协议契约

### 6.1 统一响应与标准错误码
- 成功响应：`{ "data": { ... } }`
- 错误响应：`{ "error": { "code": "ERROR_CODE", "message": "人类可读提示", "details": {} } }`
- 核心业务错误码：
  - `400 INVALID_ARGUMENT` / `MESSAGE_TOO_LARGE` / `UNSUPPORTED_MSG_TYPE`
  - `401 UNAUTHORIZED` / `INVALID_CREDENTIALS`
  - `403 USER_BANNED` / `GROUP_BANNED` / `FORBIDDEN` / `NOT_FRIENDS` / `KEY_NOT_INITIALIZED`
  - `409 CONFLICT` / `GROUP_KEY_ROTATION_REQUIRED` / `DUPLICATE_USERNAME`
  - `422 RECALL_WINDOW_EXPIRED` / `CHALLENGE_REQUIRED` / `CHALLENGE_INVALID`
  - `429 RATE_LIMITED`

### 6.2 REST API 清单（前缀 `/api/v1`）

| 模块 | 方法与路径 | 说明 |
| --- | --- | --- |
| **反爬与认证** | `POST /auth/challenge` | 获取内置 SVG 验证码（及可选轻量 PoW 挑战） |
| | `POST /auth/params` | 获取登录用 `auth_salt`（含防枚举伪造盐机制） |
| | `POST /auth/register` | 账号注册（校验反爬挑战、限流、蜜罐） |
| | `POST /auth/login` | 账号登录（下发 HttpOnly Session Cookie） |
| | `POST /auth/logout` | 退出登录并销毁当前 Session |
| | `GET /auth/me` | 获取当前登录用户信息、角色与密钥初始化状态 |
| **密钥与备份** | `PUT /keys/bootstrap` | 注册后原子上传公钥包与加密私钥备份 |
| | `GET /keys/backup` | 拉取本人的加密私钥备份包 |
| | `PUT /keys/backup` | 更新加密备份包（修改恢复口令或重置密钥对时） |
| | `POST /keys/bundles/batch` | 批量查询指定用户 IDs 的已签名公钥包 |
| **好友系统** | `GET /users/lookup?username=` | 精确用户名查询用户公开信息 |
| | `POST /friends/requests` | 发送好友申请 |
| | `GET /friends/requests` | 查看收到与发出的好友申请 |
| | `POST /friends/requests/:id/respond` | 同意或拒绝好友申请（同意后自动建立单聊会话） |
| | `GET /friends` | 获取好友列表及对应单聊会话 ID |
| | `DELETE /friends/:friend_id` | 解除好友关系 |
| **群组与群密钥** | `POST /groups` | 创建群组并提交初始 `epoch=1` 密钥信封 |
| | `GET /groups/:id` | 获取群信息、成员列表、当前 `key_epoch` 与轮换标记 |
| | `PATCH /groups/:id` | 修改群名称、简介或入群策略 |
| | `POST /groups/:id/join` | 申请或直接加入群组 |
| | `POST /groups/:id/join-requests/:req_id/review` | 审批入群申请 |
| | `POST /groups/:id/invite` | 邀请好友入群 |
| | `DELETE /groups/:id/members/:user_id` | 退群或踢出群成员（触发密钥轮换标记） |
| | `POST /groups/:id/transfer-owner` | 转让群主 |
| | `DELETE /groups/:id` | 解散群组 |
| | `POST /groups/:id/keys/rotate` | 提交新一轮 `epoch` 的全员密封群密钥信封（带 `expected_epoch`） |
| | `GET /groups/:id/keys/envelopes` | 拉取当前用户在指定群内的所有历史与当前纪元密钥信封 |
| **会话与消息** | `GET /conversations` | 获取会话列表（含最新密文摘要、未读数、成员已读游标、群状态） |
| | `GET /conversations/:id/messages?before_seq=&limit=` | 分页拉取历史密文消息 |
| | `POST /conversations/:id/messages` | 发送端到端加密文字/Emoji 消息（幂等 `client_msg_id`） |
| | `POST /conversations/:id/messages/:msg_id/recall` | 撤回 2 分钟内本人发送的消息 |
| | `POST /conversations/:id/read` | 上报已读游标（REST 兜底） |
| | `GET /conversations/:id/messages/:msg_id/readers` | 查询群聊某条消息的已读与未读成员名单 |
| | `GET /sync?after_event_id=` | 断线重连后拉取增量控制事件（撤回、已读、群密钥、封禁） |
| **实时连接** | `POST /ws/ticket` | 申请 30 秒一次性 WebSocket 连接票据 |
| **超级管理员** | `GET /admin/users?q=&status=&page=` | 查看用户列表与封禁状态 |
| | `POST /admin/users/:id/ban` | 封禁用户（即时踢下线、吊销会话、写审计） |
| | `POST /admin/users/:id/unban` | 解封用户 |
| | `GET /admin/groups?q=&status=&page=` | 查看群组列表与状态 |
| | `POST /admin/groups/:id/ban` | 封禁群组（广播通知、阻断写入、写审计） |
| | `POST /admin/groups/:id/unban` | 解封群组 |
| | `GET /admin/audit-logs?page=` | 查询超级管理员操作审计日志 |

### 6.3 WebSocket 帧协议（`wss://<host>/api/v1/ws?ticket=...`）

所有帧采用 JSON 编码：`{ "type": "<event_type>", "ts": 1765690000000, "payload": { ... } }`。

- **客户端上行帧**：
  - `ping`：心跳探测（每 25 秒一次）
  - `read.ack`：`{ "conversation_id": "...", "last_read_seq": 42 }`
- **服务端下行帧**：
  - `pong`：心跳响应（超过 60 秒无读活性服务端主动断开释放连接）
  - `message.new`：推送新加密消息完整元数据与密文（含 `seq`, `created_at_ms`）
  - `message.recalled`：`{ "conversation_id", "message_id", "seq", "recalled_by", "recalled_at_ms", "event_id" }`
  - `read.receipt`：`{ "conversation_id", "user_id", "last_read_seq", "read_at_ms", "event_id" }`
  - `friend.request` / `friend.accepted` / `friend.removed`
  - `group.updated` / `group.member_changed` / `group.key_rotation_required` / `group.key_rotated`
  - `group.banned` / `group.unbanned`
  - `system.force_disconnect`：`{ "reason": "user_banned" | "session_revoked", "detail": "..." }`

**断线重连与状态同步流**：
客户端检测到 WS 断开后采用指数退避（1s → 2s → 4s → 上限 30s + 随机抖动）重连；连接建立后立即执行 `GET /api/v1/sync?after_event_id=<local_cursor>` 与活跃会话增量消息拉取，将离线期间发生的新消息、消息撤回、已读推进及群密钥轮换全部对齐。

---

## 7. 工程目录规划与进程内并发设计

### 7.1 后端 Go 目录结构
```text
server/
├── cmd/server/main.go          # 程序入口、CLI 子命令 (serve / init-admin / backup)
├── internal/
│   ├── config/                 # 环境变量解析与校验
│   ├── domain/                 # 核心领域模型、错误码定义
│   ├── db/                     # SQLite 读写池初始化、PRAGMA、嵌入式 migrations
│   │   └── migrations/
│   ├── security/               # Argon2id、Session Hash、RateLimiter、SVG Captcha、PoW
│   ├── cache/                  # 进程内 SessionCache、BannedUserCache、BannedGroupCache、TicketStore
│   ├── repo/                   # SQLite Repository 实现（全参数化查询）
│   ├── service/                # Auth / Key / Friend / Group / Message / Sync / Admin 业务逻辑
│   ├── ws/                     # WebSocket Hub、Client 读写协程、分片连接管理、封禁强踢
│   └── httpapi/                # Router、中间件、REST Handler、内嵌前端静态托管
└── go.mod
```

### 7.2 进程内并发与锁层次规范
为避免高并发场景下的死锁与慢客户端阻塞广播：
1. **锁获取顺序单向化**：绝不在持有 `WSHub` 锁的情况下查询 SQLite，也不在持有数据库写事务锁的情况下直接向网络写数据；广播推送必须在数据库事务 `Commit` 之后异步派发。
2. **每连接独立有界发送队列**：每个 WS 客户端持有固定缓冲通道（如 `sendCh := make(chan []byte, 128)`），由专属 `writePump` 协程串行写出；若某个慢客户端通道写满，立即主动关闭该连接让其走重连增量同步，严禁阻塞整个 `WSHub` 广播。
3. **后台守护协程（统一由根 `context.Context` 优雅停机）**：
   - 每 5 分钟清理过期 Session、过期 RateLimiter 桶、过期反爬挑战与 WS Ticket；
   - `SIGINT`/`SIGTERM` 时先停止接入新请求、优雅关闭所有 WS 连接、执行 `PRAGMA wal_checkpoint(TRUNCATE)` 后退出。

### 7.3 前端 React + Vite + TypeScript 目录结构
```text
web/
├── src/
│   ├── crypto/                 # 纯密码学模块（零 React 依赖，可独立 Vitest 单测）
│   │   ├── worker.ts           # Web Worker 入口（Argon2id + 密钥派生 + 加解密）
│   │   ├── client.ts           # Worker 通信封装
│   │   ├── identity.ts         # 密钥生成、签名验签、安全指纹、加密备份恢复
│   │   ├── dm.ts               # 单聊 E2EE 加解密
│   │   └── group.ts            # 群密钥信封封装解封、群消息加解密
│   ├── storage/                # IndexedDB 封装（本地私钥、群密钥缓存、解密消息缓存、sync_cursor）
│   ├── api/                    # 统一 HTTP Client 与 DTO 类型定义
│   ├── ws/                     # WebSocket 状态机、心跳、退避重连、事件分发
│   ├── stores/                 # Zustand 状态（auth / contacts / conversations / messages / admin）
│   ├── features/
│   │   ├── auth/               # 登录、注册（含验证码/PoW）、密钥备份设置与新设备恢复解锁页
│   │   ├── chat/               # 会话列表、消息气泡（纯文本+Emoji）、Emoji选择器、已读标注、2分钟撤回倒计时
│   │   ├── contacts/           # 好友搜索、好友申请与好友列表
│   │   ├── groups/             # 建群、入群审批、成员管理、密钥轮换状态提示
│   │   └── admin/              # 超管控制台（用户封禁、群组封禁、审计日志）
│   └── components/             # 通用基础 UI 组件
├── vite.config.ts
└── tsconfig.json               # strict: true
```

---

## 8. 部署与运行要求

1. **构建与交付**：
   - 前端执行 `npm run build` 生成静态产物，通过 Go `go:embed` 打入后端二进制（开发态通过 Vite Proxy 联调）。
   - 后端执行 `CGO_ENABLED=0 go build ./cmd/server`，产出单个可执行文件即可直接运行。
2. **核心环境变量**：
   - `CHAT_LISTEN_ADDR`：服务监听地址（默认 `127.0.0.1:8080`）
   - `CHAT_DB_PATH`：SQLite 文件路径（默认 `./data/chat.db`）
   - `CHAT_SERVER_PEPPER`：32 字节以上随机密钥（用于防用户名枚举假盐生成，首次启动必填）
   - `CHAT_COOKIE_SECURE`：生产环境必须为 `true`
   - `CHAT_ALLOWED_ORIGINS`：允许访问与建立 WS 的前端域名白名单
   - `CHAT_ENABLE_POW`：是否启用登录/注册轻量 PoW（默认 `true`）
3. **HTTPS 强制说明**：
   - 浏览器原生 Web Crypto API（`window.crypto.subtle`）在非 `localhost` 环境下**强制要求 HTTPS 安全上下文**。
   - 生产/内网部署必须使用 Caddy/Nginx 反向代理终结 TLS（支持 HTTP/1.1 Upgrade 转发 WebSocket），或由 Go 服务直接加载内网 CA 签发的 TLS 证书启用原生 HTTPS。

---

## 9. 需求覆盖与测试验收矩阵

| Spec 条目 | 核心验收场景 | 自动化测试要求 |
| --- | --- | --- |
| **1. 登录、注册与轻量反爬** | 正常注册登录；重名大小写拦截；不存在用户返回一致盐形态；超频限流返回 429；注册无验证码/挑战拒绝；登录失败 ≥3 次触发挑战与连续失败退避 | Go 单元/集成测试覆盖认证、限流器、挑战过期与防枚举 |
| **2. 好友、群组、单聊与群聊** | 精确搜索加好友、同意/拒绝、删好友后禁发消息；建群、三种入群策略、权限矩阵、踢人/退群/解散；在线实时收发与离线重连同步 | 集成测试覆盖全状态机与并发 `go test -race` |
| **3. 超管封禁用户与群组** | 超管封禁用户立即断开 WS、清除 Session、拒绝后续请求；封禁群组即时广播并阻断发消息/入群/轮换；解封恢复；自封与最后超管保护；审计日志完整落库 | 集成测试验证 WS 断连帧、403 拦截与审计记录 |
| **4. 端到端加密与密钥备份** | 数据库中无明文；单聊/群聊加解密成功；篡改密文或跨会话重放被 AAD/GCM 拒绝；新成员入群无法解旧消息；退群/被踢后强制轮换无法解新消息；新设备凭恢复口令完整恢复并解密历史消息 | 前端 Vitest 密码学全链路单测 + 服务端密文断言测试 |
| **5. 消息已读功能** | 单聊已读游标实时推送与状态切换；群聊已读人数计算与已读/未读人员列表查询；游标单调不回退、不越界 | 后端游标边界单测 + 端到端实时推送测试 |
| **6. 消息撤回（2 分钟时限）** | 119 秒内本人撤回成功，数据库密文物理清空、在线端即时擦除、离线端同步擦除；121 秒撤回返回 `RECALL_WINDOW_EXPIRED`；非本人撤回返回 `403` | 注入可 mock 时钟的精确边界测试（119s / 120s / 121s） |
| **7. 文字与 Emoji（禁图/视频）** | 普通文本、多语言字符、复合 Unicode Emoji 正常加解密渲染；XSS 载荷按纯文本安全转义；超长文本与非 `text` 类型被服务端拒绝 | 前后端输入校验与渲染安全测试 |
