# 宿主机 TLS 会话密钥定位验证记录

日期：2026-12-19。环境：Windows 11 x64（build 26300）、项目 Python 3.12.10、Frida 17.32.1、示例 C2 `192.168.18.129:443`（HTTPS，证书已由用户加入宿主受信任根）。正常样本只读分析，未修改现有 VM、`run_dynamic`、Skill 或“项目分析”页面。

## 1. 协议与地址角色

- 通过 SspiCli `InitializeSecurityContextW` + `QueryContextAttributesW(SECPKG_ATTR_CONNECTION_INFO)` 查询，实际连接为 **TLS 1.3**（`dwProtocol=0x2000`），对称算法 **AES-128**（`aiCipher=0x660E`），哈希 **SHA-256**（`aiHash=0x800C`）。
- 页面显示的 6 条 `KeyDataBlob` 记录实际是 **3 个 32 字节 TLS 1.3 traffic secret 各被导入两次**，不是 6 把不同密钥。
  - 第 1、4 条：`server_application_traffic_secret_0`，派生出 `BCryptDecrypt` 使用的密钥（服务端→客户端）。
  - 第 2、5 条：`client_application_traffic_secret_0`，派生出 `BCryptEncrypt` 使用的密钥（客户端→服务端）。
  - 第 3、6 条：另一个 32 字节 TLS 1.3 secret，未匹配到当前捕获的记录加解密；具体名称尚未确认。
- 真正的 AES-128 工作密钥由上述 traffic secret 经 `HKDF-Expand-Label(secret, "key", "")` 派生，位于 `OpaqueKeyBlob` 内偏移 `0x1c`；当前报告输出的是上一级 traffic secret 地址。验证流程直接用地址处 traffic secret 派生 AES key，再解密 TLS 记录，因此验证通过即说明该地址保存的密钥材料对应当前流量。

## 2. 无害 WinHTTP HTTPS 测试（`winhttp_test.exe`）

- 测试程序：`agent/data/host_tls_test/winhttp_test.cs`，用 csc 编译为 x64 EXE；直接调用 `WinHttpOpen/Connect/OpenRequest/SendRequest/ReceiveResponse` 访问 `https://192.168.18.129/`，不涉及恶意行为。
- 命令：
  ```
  tools\python\python.exe agent\main_host_tls.py agent\data\host_tls_test\winhttp_test.exe --seconds 6
  ```
- 结果：`status=succeeded`，`keys=6`，全部为 `BCryptImportKey` / `KeyDataBlob`，`size=32`；`targets` 记录 `WinHttpConnect 192.168.18.129:443`、`WinHttpOpenRequest GET / secure=True`。
- 带验证证据的运行：`winhttp_test_20261219_165145_273e633e/`（`evidence.json`：6 个 key、3 条记录）；验证结果：
  - 第 1、4 条：`passed`，服务端→客户端，匹配 2 条记录；
  - 第 2、5 条：`passed`，客户端→服务端，匹配 1 条记录；
  - 第 3、6 条：`failed`，未能解密任何记录。
- 期间发现并修复：样本控制台输出会混入 Python stdout，已把 Frida `spawn` 改为 `stdio='pipe'`；`OpaqueKeyBlob` 是派生出的 AES 工作密钥，保留用于内部角色匹配/验证而非列入页面地址，页面仅列 `KeyDataBlob` traffic secret。

## 3. 真实样本 `demon1.x64.exe`

- 样本：`D:\myshare\demon1.x64.exe`（457,521 字节，SHA-256 `7406705af7b8a0efb3622bb45df983d7ffc02e4c0589bd1fd732be58b6359cab`），配置端口 443、Secure=1；目标 `192.168.18.129:443`。
- 直接 CLI 运行：`status=succeeded`，`keys=6`（`KeyDataBlob`、32 字节），`targets=22`，进程结束后无 demon 残留。
- 带验证证据的运行：`demon1.x64_20261219_165229_7010dc95/`（`evidence.json`：6 个 key、13 条记录）；CLI `--verify` 结果：
  - 第 1、4 条：`passed`，服务端→客户端，匹配 5 条记录；
  - 第 2、5 条：`passed`，客户端→服务端，匹配 8 条记录，明文片段包含 `POST / HTTP/1.1`；
  - 第 3、6 条：`failed`，未能解密任何记录。
- 经 Web 插件接口运行：上传返回 `ok=true`（457,521 字节），`POST /api/tlsKeyHunter/run` 返回 `status=succeeded`、`keys=6`；`report.md` 仍只包含地址。
- 通过 Web `/api/tlsKeyHunter/verify` 对上述运行全部 6 个序号验证，结果与 CLI 一致（1/2/4/5 通过，3/6 失败）。

## 4. 页面插件

- 添加 `plugins/tls_key/package.json`、`host.ts`、`client.js`，并在 `plugins/analysis/cordis.patch.yml` 增加 `tls-key-hunter` 加载行；重启 DSH 后：
  - 首屏 boot 清单包含 `@auto-reverse/tls-key`，客户端 bundle 请求返回 HTTP 200；
  - 上传、运行、验证、报告四个 HTTP 路由经 curl 实测返回正常；
  - 客户端 bundle 已确认包含 `tk-verify` 和 `/api/tlsKeyHunter/verify`；
  - 侧边栏入口「TLS 密钥定位」由客户端在 `sidebar.panellist` 注册。
- 未做：浏览器内实际点击页面的人工目视验证（当前通过 HTTP 接口与 bundle 内容核对）。

## 5. Sliver/Go TLS 实测（2026-12-20）

- 载荷：`D:\myshare\sliver_https.exe`，27,200,512 字节，SHA-256 `850604a9fac78242d1b894a9d2e88c62f7325de2f695a8b45daf93341cb4601c`；PE x64 Console 子系统，Go 1.27.3，未 Garble，调试构建存在 `SSLKEYLOGFILE` 支持和函数符号。静态字符串 C2 为 `https://192.168.18.129:8443?no-fallback=true`；运行时服务端为 TLS 1.3 / `TLS_AES_128_GCM_SHA256`。
- 服务端：Sliver HTTPS listener 监听 `8443`，自签证书 `CN=localhost`；用户已设置服务端 `SSLKEYLOGFILE`。当前模块使用进程内 Hook 采集密钥和记录，未直接读取服务端 keylog 文件。
- Frida 探针：成功 Hook `crypto/tls.(*Config).writeKeyLog`、`crypto/tls.(*Conn).write`、`crypto/tls.(*halfConn).decrypt`，得到 4 个 32 字节 traffic secret 地址（`CLIENT_HANDSHAKE_TRAFFIC_SECRET`、`SERVER_HANDSHAKE_TRAFFIC_SECRET`、`CLIENT_TRAFFIC_SECRET_0`、`SERVER_TRAFFIC_SECRET_0`）及加密记录。
- 临时 30 秒运行（输出根目录 `D:\myshare\sliver_runs`，测试后已清理）：`engine=go_tls`、`c2_urls=["https://192.168.18.129:8443"]`、`c2_ports=[8443]`；4 个 key、10 条记录；4 个 key 全部通过记录解密验证（AES-128-GCM-SHA256），匹配记录数分别为 1、4、3、2。
- 通过 DSH API 上传并运行 `sliver_https_20261220_143043_61bccca6`：上传返回 `ok=true`（27,200,512 字节），30 秒运行得到 12 个 key（3 个 HTTPS 连接，各 4 个 traffic secret）、25 条记录；逐 key 调用 `/api/tlsKeyHunter/verify` 的结果为 11 个 `passed`，第 8 个 `SERVER_TRAFFIC_SECRET_0` 为 `failed`，原因是该连接在观察窗口内没有捕获到服务端应用数据记录。客户端应用数据明文包含 `POST /.../app.min.php?...`，验证通过时可见方向、密文套件与明文片段。
- 页面：重启项目 DSH 后，`/plugins/??@auto-reverse/tls-key/client.js` 返回 HTTP 200，bundle 已包含 `Sliver / Go TLS`、`C2 端口`、`client_random_hex` 等新逻辑；当前页面 token 对应的 boot 清单包含 `@auto-reverse/tls-key`。上传、运行、验证接口经 curl 实测；未做浏览器内人工点击。
- Havoc 回归：`demon1.x64.exe` 运行 10 秒仍为 `engine=windows_schannel`、6 个 `BCryptImportKey` key、`c2_ports=[443]`，原 Schannel 路径未被破坏。
- 说明：HTTPS C2 的 Go driver 可能在每次轮询新建 TLS 连接，观察窗口内会出现多组 traffic secret；某个连接没有服务端应用记录时，对应 `SERVER_TRAFFIC_SECRET_0` 无法用记录验证。增加观察秒数可提高覆盖率，但不保证每条密钥都有可解密记录。

## 6. 限制

- Havoc/Windows 验证仅支持 TLS 1.3 / AES-GCM（nonce 12、tag 16、key 16/32 尝试）；Go/Sliver 额外支持 TLS 1.3 AES-256-GCM 与 ChaCha20-Poly1305；两类引擎都不支持 TLS 1.2、CBC、CCM 等其他模式。
- Go/Sliver 引擎当前仅支持未 Garble 的 `--debug` / `--skip-symbols` 载荷；默认 Garble release 载荷的符号和字符串被混淆，暂不在支持范围。C2 端口从载荷中可读的 `scheme://host[:port]` 端点提取；载荷无可读字符串时 `c2_urls`/`c2_ports` 可能为空。
- Go 验证按记录方向尝试序号范围 `0..HOST_TLS_GO_MAX_SEQUENCE`（默认 256）；超长连接或超过记录上限时可能无法验证某些密钥。服务端 `SSLKEYLOGFILE` 尚未作为模块输入接入。
- 证据不是网卡级 pcap：保存的是 Schannel 交给 `BCryptEncrypt` / `BCryptDecrypt` 的 TLS 记录密文与 nonce/AAD/tag；每个 API 最多 12 条、每条最多 4096 字节。若本次捕获不到可解密的记录，验证会失败。
- `evidence.json` 与 `frida_messages.jsonl` 含密钥材料、TLS 密文和可能的解密片段；只保存在本地结果目录，注意保管。
- 地址仅在本次进程存活期间有效，ASLR 下每次运行不同；验证使用运行期间从地址读出的密钥材料，不是进程退出后再读地址。
- Frida 注入可能被样本反调试发现；未捕获记录不等于不存在 TLS 会话。
- `KeyDataBlob` 内部布局按当前 Windows 版本的观测结果解析（12 字节头 + 4 字节算法名长度 + UTF-16 算法名 + 密钥字节）；解析失败时该条不记录，不猜测地址。
- 宿主机直接运行样本的风险高于隔离 VM：仅应在授权靶场、独立账号与受限网络下使用；本模块不自动修改防火墙或系统设置。
