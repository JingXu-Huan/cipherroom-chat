# 前后端共享接口与密码学契约（API & Crypto Contract）

> 本文件作为前后端并行开发的唯一字段级事实标准（Single Source of Truth），严格遵循 [constitution.md](./constitution.md) 与 [design.md](./design.md)。所有编码字段名、二进制编码方式、AAD 拼接格式与错误码必须 100% 与本文档一致。

---

## 1. 通用约定

- **时间格式**：所有时间戳均为 UTC 毫秒整数（`int64`，字段后缀 `_ms`）。
- **二进制编码**：JSON 中所有字节数组（盐值、公钥、签名、Nonce、密文）均使用 **标准 Base64（带 padding，RFC 4648）** 字符串传输，字段命名以 `_b64` 结尾或在契约中明确标注。
- **响应包装**：
  - 成功：`{ "data": <T> }`
  - 失败：`{ "error": { "code": "<CODE>", "message": "<msg>", "details": {} } }`
- **Cookie & CSRF**：
  - 登录成功后服务端设置 `Set-Cookie: chat_session=<token>; HttpOnly; SameSite=Lax; Path=/`（当 `CHAT_COOKIE_SECURE=true` 时附带 `Secure`）。
  - 所有非 GET/HEAD/OPTIONS 请求前端必须携带 Header：`X-Requested-With: XMLHttpRequest`。
  - 后端校验 `Origin`（若存在）在白名单内，且非安全方法校验 `X-Requested-With: XMLHttpRequest`。
- **标准错误码**：
  - `400`: `INVALID_ARGUMENT`, `MESSAGE_TOO_LARGE`, `UNSUPPORTED_MSG_TYPE`
  - `401`: `UNAUTHORIZED`, `INVALID_CREDENTIALS`
  - `403`: `USER_BANNED`, `GROUP_BANNED`, `FORBIDDEN`, `NOT_FRIENDS`, `KEY_NOT_INITIALIZED`
  - `404`: `NOT_FOUND`
  - `409`: `CONFLICT`, `DUPLICATE_USERNAME`, `GROUP_KEY_ROTATION_REQUIRED`, `ALREADY_FRIENDS`, `ALREADY_MEMBER`
  - `422`: `RECALL_WINDOW_EXPIRED`, `CHALLENGE_REQUIRED`, `CHALLENGE_INVALID`
  - `429`: `RATE_LIMITED`
  - `500`: `INTERNAL_ERROR`

---

## 2. 密码学精确字节格式契约（前后端一致）

### 2.1 客户端登录预派生（Auth Verifier）
- `auth_salt`: 16 字节随机字节，Base64 编码传输（`auth_salt_b64`）。
- 拼接盐：`salt_input = UTF8("chat-auth-v1:") || auth_salt_bytes`
- 算法：`Argon2id(password=UTF8(password), salt=salt_input, m=32768 (32MiB), t=2, p=1, dkLen=32)`
- 传输：`auth_verifier_b64 = Base64(32 bytes)`
- 服务端保存：`Argon2id(password=auth_verifier_bytes, salt=server_salt_16B, m=65536 (64MiB), t=3, p=1, dkLen=32)`，编码为 PHC 字符串 `$argon2id$v=19$m=65536,t=3,p=1$<salt_b64>$<hash_b64>`。

### 2.2 身份公钥自签名
- 待签名字节：`UTF8("chat-ik-dh-v1:" + user_id + ":" + String(key_version) + ":") || identity_dh_pub_32B`
- `dh_pub_signature` = `Ed25519.sign(msg, identity_sign_priv_32B)`（64 字节）。

### 2.3 加密私钥云端备份
- `kdf_salt`: 32 字节随机字节。
- `kdf_params`: `{ "m": 65536, "t": 3, "p": 1 }`
- `salt_input = UTF8("chat-backup-v1:") || kdf_salt_32B`
- `KEK = Argon2id(password=UTF8(recovery_passphrase), salt=salt_input, m=65536, t=3, p=1, dkLen=32)`
- 明文 JSON：
  ```json
  {
    "v": 1,
    "ik_sign_priv_b64": "<32B>",
    "ik_dh_priv_b64": "<32B>",
    "created_at_ms": 1765690000000
  }
  ```
- `AAD = UTF8("key-backup-v1:" + user_id + ":" + String(key_version))`
- `cipher_nonce`: 12 字节随机字节。
- `encrypted_blob = AES-256-GCM.encrypt(KEK, cipher_nonce, UTF8(plaintext_json), AAD)`

### 2.4 单聊 E2EE
- `shared_secret = X25519(my_ik_dh_priv, peer_ik_dh_pub)`（32 字节）
- 排序对：若 `userA_id < userB_id`，则 `(low_id, low_ver) = (userA_id, verA)`，`(high_id, high_ver) = (userB_id, verB)`；反之亦然。
- `pair_info = UTF8(low_id + ":" + high_id + ":v" + String(low_ver) + ":" + String(high_ver))`
- `conv_root_key = HKDF-SHA256(ikm=shared_secret, salt=UTF8("chat-dm-root-v1"), info=pair_info, len=32)`
- 每条消息：
  - `msg_salt`: 32 字节随机字节；`nonce`: 12 字节随机字节。
  - `msg_key = HKDF-SHA256(ikm=conv_root_key, salt=msg_salt, info=UTF8("chat-dm-msg-v1:" + conversation_id + ":" + client_msg_id), len=32)`
  - `AAD = UTF8("dm:v1:" + conversation_id + ":" + sender_id + ":" + client_msg_id + ":" + String(sender_key_ver) + ":" + String(peer_key_ver))`
  - `key_meta`: `{ "sender_key_version": 1, "peer_key_version": 1 }`
  - `ciphertext = AES-256-GCM.encrypt(msg_key, nonce, UTF8(plaintext_json), AAD)`

### 2.5 群聊 E2EE（纪元密钥与密封信封）
- `GK_epoch`: 32 字节随机字节。
- 对每个接收者 `recipient_user_id`（含发送者自身）：
  - 生成临时 X25519 密钥对 `(eph_priv, eph_pub)`（32B）。
  - `wrap_shared = X25519(eph_priv, recipient_ik_dh_pub)`
  - `wrap_key = HKDF-SHA256(ikm=wrap_shared, salt=UTF8("chat-gk-wrap-v1"), info=UTF8(group_id + ":" + String(epoch) + ":" + recipient_user_id), len=32)`
  - `env_nonce`: 12 字节随机字节。
  - `env_aad = UTF8(group_id + ":" + String(epoch) + ":" + sender_user_id + ":" + recipient_user_id)`
  - `encrypted_group_key = AES-256-GCM.encrypt(wrap_key, env_nonce, GK_epoch, env_aad)`
  - 签名输入：`UTF8("chat-gk-env-v1:" + group_id + ":" + String(epoch) + ":" + sender_user_id + ":" + recipient_user_id + ":") || eph_pub_32B || env_nonce_12B || encrypted_group_key`
  - `signature = Ed25519.sign(sig_input, sender_ik_sign_priv)`
- 群消息加解密：
  - `msg_salt`: 32 字节随机字节；`nonce`: 12 字节随机字节。
  - `msg_key = HKDF-SHA256(ikm=GK_epoch, salt=msg_salt, info=UTF8("chat-grp-msg-v1:" + group_id + ":" + String(epoch) + ":" + client_msg_id), len=32)`
  - `AAD = UTF8("grp:v1:" + group_id + ":" + String(epoch) + ":" + sender_id + ":" + client_msg_id)`
  - `ciphertext = AES-256-GCM.encrypt(msg_key, nonce, UTF8(plaintext_json), AAD)`

### 2.6 明文载荷格式
```json
{
  "v": 1,
  "type": "text",
  "body": "消息文本与 Emoji 👋"
}
```
- 校验规则：去首尾空白非空，Unicode 码点数 ≤ 4000，密文字节长度 ≤ 24576（24KB）。

### 2.7 安全指纹（Safety Number）
- 将两人的 `(user_id, identity_sign_pub_32B, identity_dh_pub_32B)` 按 `user_id` 字典序升序排列拼接：
  `input = UTF8("chat-fp-v1:") || UTF8(low.id) || low.sign_pub || low.dh_pub || UTF8(high.id) || high.sign_pub || high.dh_pub`
- `digest = SHA-256(input)`（32 字节）
- 取前 30 字节分成 6 组或取 12 组每组 5 位十进制数展示（前 24 字节每 2 字节大端无符号整数 `uint16 % 100000` 补零至 5 位，共 12 组 5 位数字，以空格分隔）。

### 2.8 轻量 PoW 算法（当 `pow_difficulty > 0` 时）
- 服务端在 `POST /api/v1/auth/challenge` 返回 `{ challenge_id, svg_data_url, pow_seed, pow_difficulty, expires_at_ms }`。
- 客户端寻找十进制字符串 `pow_nonce` 使得 `SHA-256(UTF8(pow_seed + ":" + pow_nonce))` 的前 `pow_difficulty` 个二进制 bit 全为 `0`（默认 `pow_difficulty = 14`，约 16,384 次哈希，浏览器 < 30ms；测试环境可配置为 `0` 关闭 PoW）。

---

## 3. REST API 精确请求与响应结构（前缀 `/api/v1`）

### 3.1 认证与反爬
- `POST /auth/challenge`
  - Req: `{}`
  - Res: `{ challenge_id, svg_data_url, pow_seed, pow_difficulty, expires_at_ms }`
- `POST /auth/params`
  - Req: `{ username }`
  - Res: `{ auth_salt_b64, challenge_required: boolean }`
- `POST /auth/register`
  - Req: `{ username, display_name, auth_salt_b64, auth_verifier_b64, challenge_id, captcha_answer, pow_nonce, website?: "" }`（`website` 为蜜罐字段，正常必须为空）
  - Res (`201`): `{ user: UserDTO }` + `Set-Cookie: chat_session`
- `POST /auth/login`
  - Req: `{ username, auth_verifier_b64, challenge_id?, captcha_answer?, pow_nonce? }`
  - Res (`200`): `{ user: UserDTO, has_key_backup: boolean }` + `Set-Cookie: chat_session`
- `POST /auth/logout`
  - Res (`200`): `{ ok: true }`（清除 Cookie）
- `GET /auth/me`
  - Res (`200`): `{ user: UserDTO, has_key_backup: boolean }`

`UserDTO`:
```json
{
  "id": "uuid",
  "username": "alice",
  "display_name": "Alice",
  "system_role": "user",
  "key_initialized": true,
  "status": "active",
  "ban_reason": null,
  "banned_until_ms": null,
  "created_at_ms": 1765690000000
}
```

### 3.2 密钥与备份
- `PUT /keys/bootstrap`
  - Req:
    ```json
    {
      "identity_sign_pub_b64": "...",
      "identity_dh_pub_b64": "...",
      "dh_pub_signature_b64": "...",
      "key_version": 1,
      "backup": {
        "encrypted_blob_b64": "...",
        "cipher_nonce_b64": "...",
        "kdf_alg": "argon2id",
        "kdf_salt_b64": "...",
        "kdf_params": { "m": 65536, "t": 3, "p": 1 }
      }
    }
    ```
  - Res (`200`): `{ key_version: 1, key_initialized: true }`
- `GET /keys/backup`
  - Res (`200`): `{ encrypted_blob_b64, cipher_nonce_b64, kdf_alg, kdf_salt_b64, kdf_params, key_version, updated_at_ms }`
- `PUT /keys/backup`（修改恢复口令时仅更新备份，或重置密钥对时可同时提供新公钥包）
  - Req: 同 `bootstrap`（公钥字段可选；若提供新公钥，则 `key_version` 必须等于当前 `+1`）
  - Res (`200`): `{ key_version, updated_at_ms }`
- `POST /keys/bundles/batch`
  - Req: `{ user_ids: ["..."] }`（最多 500 个）
  - Res (`200`): `{ bundles: KeyBundleDTO[] }`
    - `KeyBundleDTO`: `{ user_id, username, display_name, identity_sign_pub_b64, identity_dh_pub_b64, dh_pub_signature_b64, key_version }`

### 3.3 好友系统
- `GET /users/lookup?username=<exact>`
  - Res (`200`): `{ user: { id, username, display_name, status, key_initialized } }`
- `POST /friends/requests`
  - Req: `{ to_user_id, note? }`
  - Res (`201`): `{ request: FriendRequestDTO }`
- `GET /friends/requests`
  - Res (`200`): `{ incoming: FriendRequestDTO[], outgoing: FriendRequestDTO[] }`
- `POST /friends/requests/:id/respond`
  - Req: `{ action: "accept" | "reject" | "cancel" }`
  - Res (`200`): `{ request: FriendRequestDTO, conversation_id?: string }`
- `GET /friends`
  - Res (`200`): `{ friends: FriendDTO[] }`
    - `FriendDTO`: `{ user_id, username, display_name, status, conversation_id, created_at_ms }`
- `DELETE /friends/:friend_id`
  - Res (`200`): `{ ok: true }`

### 3.4 群组与群密钥
- `POST /groups`
  - Req:
    ```json
    {
      "name": "研发讨论组",
      "description": "内部技术交流",
      "join_policy": "approval",
      "member_ids": ["user_b_id"],
      "initial_envelopes": [
        {
          "recipient_user_id": "owner_id",
          "recipient_key_version": 1,
          "ephemeral_pub_b64": "...",
          "encrypted_group_key_b64": "...",
          "nonce_b64": "...",
          "signature_b64": "..."
        }
      ]
    }
    ```
  - Res (`201`): `{ group: GroupDetailDTO }`
  - 注：`POST /groups` 支持一步传入 `group_id`（客户端预生成 UUIDv7，服务端校验格式与唯一性），从而在建群前前端即可确定 `group_id` 完成 `epoch=1` 的信封封装与签名！若未传 `initial_envelopes`，服务端创建 `current_key_epoch=0, needs_key_rotation=1` 的群，前端拿到 `group.id` 后立即调用 `POST /groups/:id/keys/rotate`（`expected_epoch: 0`, `new_epoch: 1`）完成初始化。**推荐采用两步流（建群返回 `id` → 前端封装 `epoch=1` 信封提交 `rotate`）**，协议最简洁、避免客户端伪造 ID！
- `GET /groups/:id`
  - Res (`200`): `{ group: GroupDetailDTO }`
    - `GroupDetailDTO`: `{ id, name, description, owner_id, join_policy, max_members, current_key_epoch, needs_key_rotation, status, ban_reason, created_at_ms, members: GroupMemberDTO[] }`
    - `GroupMemberDTO`: `{ user_id, username, display_name, role, last_read_seq, last_read_at_ms, joined_at_ms, user_status }`
- `PATCH /groups/:id`
  - Req: `{ name?, description?, join_policy? }`
  - Res (`200`): `{ group: GroupDetailDTO }`
- `POST /groups/:id/join`
  - Req: `{ note? }`
  - Res (`200`): `{ joined: boolean, request?: GroupJoinRequestDTO }`
- `GET /groups/:id/join-requests`
  - Res (`200`): `{ requests: GroupJoinRequestDTO[] }`
- `POST /groups/:id/join-requests/:req_id/review`
  - Req: `{ action: "accept" | "reject" }`
  - Res (`200`): `{ request: GroupJoinRequestDTO }`
- `POST /groups/:id/invite`
  - Req: `{ user_ids: string[] }`
  - Res (`200`): `{ added_user_ids: string[] }`
- `PATCH /groups/:id/members/:user_id/role`
  - Req: `{ role: "admin" | "member" }`
  - Res (`200`): `{ ok: true }`
- `DELETE /groups/:id/members/:user_id`（自己调用即退群，群主/管理员调用即踢人）
  - Res (`200`): `{ ok: true }`
- `POST /groups/:id/transfer-owner`
  - Req: `{ new_owner_id }`
  - Res (`200`): `{ ok: true }`
- `DELETE /groups/:id`（解散群组）
  - Res (`200`): `{ ok: true }`
- `POST /groups/:id/keys/rotate`
  - Req:
    ```json
    {
      "expected_epoch": 0,
      "envelopes": [
        {
          "recipient_user_id": "...",
          "recipient_key_version": 1,
          "ephemeral_pub_b64": "...",
          "encrypted_group_key_b64": "...",
          "nonce_b64": "...",
          "signature_b64": "..."
        }
      ]
    }
    ```
  - Res (`200`): `{ key_epoch: 1, needs_key_rotation: false }`
- `GET /groups/:id/keys/envelopes?after_epoch=0`
  - Res (`200`): `{ envelopes: GroupKeyEnvelopeDTO[] }`
    - `GroupKeyEnvelopeDTO`: `{ group_id, key_epoch, recipient_user_id, recipient_key_version, sender_user_id, ephemeral_pub_b64, encrypted_group_key_b64, nonce_b64, signature_b64, created_at_ms }`

### 3.5 会话、消息、已读、撤回与同步
- `GET /conversations`
  - Res (`200`): `{ conversations: ConversationSummaryDTO[], latest_event_id: number }`
    - `ConversationSummaryDTO`:
      ```json
      {
        "id": "conv_id",
        "type": "direct",
        "last_seq": 12,
        "my_last_read_seq": 10,
        "unread_count": 2,
        "updated_at_ms": 1765690000000,
        "peer": { "user_id": "...", "username": "...", "display_name": "...", "status": "active", "is_friend": true },
        "group": { "name": "...", "status": "active", "ban_reason": null, "current_key_epoch": 1, "needs_key_rotation": false, "member_count": 5, "my_role": "owner" },
        "members_read_state": [{ "user_id": "...", "last_read_seq": 12, "last_read_at_ms": 1765690000000 }],
        "last_message": MessageDTO | null
      }
      ```
- `GET /conversations/:id/messages?before_seq=0&after_seq=0&limit=50`
  - Res (`200`): `{ messages: MessageDTO[], has_more: boolean }`
- `POST /conversations/:id/messages`
  - Req:
    ```json
    {
      "client_msg_id": "uuid",
      "msg_type": "text",
      "key_epoch": 0,
      "key_meta": { "sender_key_version": 1, "peer_key_version": 1 },
      "ciphertext_b64": "...",
      "nonce_b64": "...",
      "msg_salt_b64": "..."
    }
    ```
  - Res (`201`): `{ message: MessageDTO }`
  - `MessageDTO`:
    ```json
    {
      "id": "uuid",
      "conversation_id": "conv_id",
      "seq": 13,
      "client_msg_id": "uuid",
      "sender_id": "user_a",
      "msg_type": "text",
      "key_epoch": 0,
      "key_meta": { "sender_key_version": 1, "peer_key_version": 1 },
      "ciphertext_b64": "...",
      "nonce_b64": "...",
      "msg_salt_b64": "...",
      "status": "normal",
      "created_at_ms": 1765690000000,
      "recalled_at_ms": null
    }
    ```
- `POST /conversations/:id/messages/:msg_id/recall`
  - Res (`200`): `{ message_id, conversation_id, seq, status: "recalled", recalled_at_ms }`
- `POST /conversations/:id/read`
  - Req: `{ last_read_seq: 13 }`
  - Res (`200`): `{ conversation_id, last_read_seq: 13, last_read_at_ms }`
- `GET /conversations/:id/messages/:msg_id/readers`
  - Res (`200`): `{ message_id, seq, read_members: ReaderDTO[], unread_members: ReaderDTO[] }`
    - `ReaderDTO`: `{ user_id, username, display_name, last_read_seq, last_read_at_ms }`
- `GET /sync?after_event_id=0&limit=200`
  - Res (`200`): `{ events: SyncEventDTO[], latest_event_id: number, has_more: boolean }`
    - `SyncEventDTO`: `{ event_id, conversation_id, event_type, payload, created_at_ms }`

### 3.6 实时票据与超管治理
- `POST /ws/ticket`
  - Res (`200`): `{ ticket: "...", expires_at_ms }`
- `GET /admin/users?q=&status=&page=1&page_size=20`
  - Res (`200`): `{ users: UserDTO[], total: number }`
- `POST /admin/users/:id/ban`
  - Req: `{ reason, duration_minutes?: number }`（`duration_minutes` 为空或 0 表示永久封禁）
  - Res (`200`): `{ user: UserDTO }`
- `POST /admin/users/:id/unban`
  - Req: `{ reason? }`
  - Res (`200`): `{ user: UserDTO }`
- `GET /admin/groups?q=&status=&page=1&page_size=20`
  - Res (`200`): `{ groups: AdminGroupDTO[], total: number }`
- `POST /admin/groups/:id/ban`
  - Req: `{ reason }`
  - Res (`200`): `{ group: AdminGroupDTO }`
- `POST /admin/groups/:id/unban`
  - Req: `{ reason? }`
  - Res (`200`): `{ group: AdminGroupDTO }`
- `GET /admin/audit-logs?page=1&page_size=50`
  - Res (`200`): `{ logs: AuditLogDTO[], total: number }`

---

## 4. WebSocket 帧格式（`ws(s)://<host>/api/v1/ws?ticket=<ticket>`）

统一帧：`{ "type": "<event>", "ts": 1765690000000, "payload": { ... } }`

- 上行：
  - `ping`: `{}`
  - `read.ack`: `{ conversation_id, last_read_seq }`
- 下行：
  - `pong`: `{}`
  - `message.new`: `{ message: MessageDTO }`
  - `message.recalled`: `{ event_id, conversation_id, message_id, seq, recalled_by, recalled_at_ms }`
  - `read.receipt`: `{ event_id, conversation_id, user_id, last_read_seq, read_at_ms }`
  - `friend.request`: `{ request: FriendRequestDTO }`
  - `friend.accepted`: `{ request: FriendRequestDTO, conversation_id }`
  - `friend.removed`: `{ friend_id, conversation_id }`
  - `group.updated`: `{ event_id, group_id }`
  - `group.member_changed`: `{ event_id, group_id, action, user_id, needs_key_rotation }`
  - `group.key_rotation_required`: `{ group_id, current_key_epoch }`
  - `group.key_rotated`: `{ event_id, group_id, key_epoch }`
  - `group.banned`: `{ event_id, group_id, reason }`
  - `group.unbanned`: `{ event_id, group_id }`
  - `system.force_disconnect`: `{ reason: "user_banned" | "session_revoked", detail }`
