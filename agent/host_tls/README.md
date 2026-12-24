# 宿主机 TLS 会话密钥定位

位置：`agent/host_tls`；命令行入口：`agent/main_host_tls.py`；页面插件：`plugins/tls_key`（DSH 侧边栏「TLS 密钥定位」）。

在 Win11 宿主机直接运行 64 位 Windows PE EXE，用 Frida 在 `spawn` 后、样本恢复执行前注入钩子：Havoc/Windows 样本记录 Schannel 通过 CNG/BCrypt 导入的 TLS 会话密钥在进程内的绝对地址；Sliver/Go 样本自动切换到 Go `crypto/tls` Hook，记录 traffic secret 地址和角色标签。为验证地址正确性，同时读取地址处密钥材料并抓取 TLS 记录密文，保存为 `evidence.json`；页面可按地址点击验证 AES-GCM 解密。不修改现有动态分析 VM、`run_dynamic`、Skill 和“项目分析”页面。

## 输入与输出

输入：64 位 PE EXE 的路径（CLI），或页面选择的 `.exe`（上限 256 MiB）。
输出目录：`agent/data/host_tls/<样本名>_<本地时间>_<8位编号>/`

| 文件 | 内容 |
|---|---|
| `result.json` | 结构化结果：样本身份、PID、状态、`engine`、`c2_urls`/`c2_ports`、`keys` 地址列表、`targets` 连接目标、限制、`evidence_file` 路径 |
| `report.md` | 仅按行列出 **TLS 会话密钥绝对地址** |
| `evidence.json` | 验证证据：各地址的密钥材料及捕获的 TLS 记录（nonce/AAD/tag/密文）；**含敏感数据** |
| `frida_messages.jsonl` | Frida 原始钩子消息（每行一条，也含验证证据） |

`keys` 每项记录：`sequence`、`api`、`address`（密钥原始字节的绝对地址）、`size`、`blob_type`、`blob_address`、`blob_size`、`key_data_address`、`key_data_size`、`module`/`module_base`/`caller_address`、`call_stack_modules`、`thread_id`、`captured_at`；Go 路径额外包含 `label`、`direction`、`client_random_hex`。地址以十六进制字符串保存，避免 JSON 整数精度问题。`engine` 为 `windows_schannel` 或 `go_tls`。

## 原理与边界

- 本机 Win11 的 `schannel.dll` 未导出 `SslGenerateMasterKey`，因此在 `bcrypt.dll` 的密钥导入边界挂钩。
- `BCryptGenerateSymmetricKey` 记录 `pbSecret` 指针与长度；`BCryptDeriveKey` 记录派生输出缓冲区；`BCryptImportKey` **只记录 `KeyDataBlob`**（TLS 会话密钥材料；`OpaqueKeyBlob` 为派生出的 AES 工作密钥，不加入密钥地址列表）。
- `KeyDataBlob` 62 字节示例：12 字节头（magic `KDBM`、版本、密钥数据长度）+ 4 字节算法名长度 + 14 字节 UTF-16 算法名 + 密钥字节；按头部长度字段计算密钥字节地址，并读取该地址处密钥材料写入 `evidence.json`（页面不显示密钥内容）。
- 调用栈过滤：只保留栈中含 `schannel.dll` 的 BCrypt 调用。
- 挂钩 `BCryptEncrypt` / `BCryptDecrypt`：读取 `BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO` 的 nonce、AAD、tag 和 TLS 记录密文，按 API 各最多保存 12 条、每条最多 4096 字节。
- 验证方法：对每个密钥地址，尝试用 TLS 1.3 `HKDF-Expand-Label(secret, "key", ...)` 派生 AES key，再用捕获的 nonce/AAD/tag 对记录密文做 AES-GCM 解密；tag 校验通过即说明地址处密钥材料对应本次 TLS 流量。
- 同时挂钩 `winhttp.dll!WinHttpConnect` / `WinHttpOpenRequest` 记录目标主机、端口与 `secure` 标志。
- 用 Frida `spawn`（`stdio='pipe'`，避免样本控制台输出污染结果）确保钩子在进程恢复前加载；观察结束后 `taskkill /T /F` 结束进程树并清理临时 work 目录。

## Sliver / Go TLS 引擎

- 引擎识别：载荷包含 Go build info、Sliver 模块标记或 `crypto/tls.(*Config).writeKeyLog` 符号时使用 Go TLS 引擎，否则沿用 Windows Schannel。当前支持未使用 Garble 混淆的 Go/Sliver 载荷（`--debug` 或 `--skip-symbols`）；默认 Garble release 载荷暂不支持。
- 符号解析：使用项目自带 `tools/radare2/bin/rabin2.exe -s -j` 解析 `crypto/tls.(*Config).writeKeyLog`、`crypto/tls.(*Conn).write`、`crypto/tls.(*halfConn).decrypt` 的 RVA，再与主模块运行期基址相加。
- 地址来源：Hook `writeKeyLog` 入口，按 Go 寄存器 ABI 读取 `label`、`client_random` 和 `secret` slice 指针；保存的 `address` 是 traffic secret 字节切片的绝对地址，`label` 区分 client/server 与 handshake/application。
- 记录来源：`(*Conn).write` 捕获客户端→服务端 TLS 记录，`(*halfConn).decrypt` 捕获服务端→客户端 TLS 记录；只保留 TLS 1.3 外层 `application_data(23)` 的完整加密记录，最多 `HOST_TLS_GO_MAX_RECORDS` 条。
- 验证：对每个 traffic secret 派生 TLS 1.3 key/IV，支持 AES-128-GCM-SHA256、AES-256-GCM-SHA384、ChaCha20-Poly1305-SHA256；由于没有直接读取 `halfConn.seq`，按记录方向在 `0..HOST_TLS_GO_MAX_SEQUENCE` 内尝试序号并用 AEAD tag 校验。
- C2 端口：从载荷字符串提取 `https://host[:port]` / `mtls://host[:port]` 端点，优先使用带显式端口的候选，生成 `c2_urls` 与 `c2_ports`，页面显示引擎和 C2 端口。
- HTTPS 可能每次轮询新建 TLS 连接，一次运行会出现多组四元 traffic secret（按 `client_random`/label 区分）；部分密钥可能因观察窗口内没有对应方向的 TLS 记录而无法验证。
- 服务端 `SSLKEYLOGFILE` 可作为独立交叉来源；当前模块主要依赖进程内 Hook 与记录解密，尚未读取服务端 keylog 文件。默认 Garble 载荷的后续内存定位可再接服务端 keylog。

## 直跑入口

```powershell
tools\python\python.exe agent\main_host_tls.py D:\myshare\demon1.x64.exe --seconds 30
tools\python\python.exe agent\main_host_tls.py D:\myshare\sliver_https.exe --seconds 30
tools\python\python.exe agent\main_host_tls.py --verify <run_id> --key-index 1
```

第一条执行分析并写结果；第二条对指定运行的某个地址做解密验证，返回 JSON（`passed`/`failed`、方向、匹配记录数、明文片段）。`--output-root` 可指定结果根目录。

## 页面插件（`plugins/tls_key`）

- 侧边栏「TLS 密钥定位」：上传 `.exe` → 选择观察秒数 → 点击「开始分析」→ 页面自动识别 Havoc/Sliver 引擎，显示引擎、C2 地址/端口、TLS 会话密钥地址；Go 密钥还显示 `label` 与 `client_random` 缩略值。每个地址旁有「验证」按钮，点击后使用 `evidence.json` 中的 TLS 记录和地址处密钥材料尝试解密，显示通过/失败、方向与明文片段。
- 路由：`POST /api/tlsKeyHunter/upload`（流式上传，返回 `upload_id`）、`POST /api/tlsKeyHunter/run`（调用 `main_host_tls.py`）、`POST /api/tlsKeyHunter/verify`（按 `run_id` + `key_index` 验证）、`GET /api/tlsKeyHunter/report`（读取 `report.md`/`result.json`）。
- 安装/加载：`plugins/analysis/cordis.patch.yml` 增加 `tls-key-hunter` 一行；重启 DSH 生效。页面不注册 LLM 工具、不占用模型额度。

## 前提与限制

- Havoc/Schannel 路径需要可信的 HTTPS 连接：若样本自带 `Secure=TRUE`，目标证书必须被宿主信任（或样本忽略证书错误），C2 必须可达；否则不会产生 TLS 会话密钥。Sliver/Go HTTP driver 默认 `InsecureSkipVerify=true`，不要求宿主信任服务端证书。
- 地址仅对本次进程运行有效（ASLR 每次变化）；进程退出后失效。页面验证使用的是运行期间从地址读出的密钥材料与抓取的 TLS 记录；**不是进程退出后再读地址**。
- 实测 Win11 TLS 1.3 本次运行的 6 条记录是 3 个 32 字节 traffic secret 各导入两次：其中两个方向对应的地址可解密记录，另一组（页面顺序第 3/6 条）未能匹配到记录。
- Havoc 验证目前针对 TLS 1.3 / AES-128-GCM（nonce 12、tag 16）；Go 验证支持 TLS 1.3 的 AES-128/256-GCM 与 ChaCha20-Poly1305，暂不支持 TLS 1.2；不是保存网卡级 pcap，保存的是加密层 TLS 记录密文与 AEAD 参数。
- `evidence.json` 与 `frida_messages.jsonl` 含密钥材料和 TLS 密文；只在本地结果目录保存，注意保管。
- Frida 注入可能被样本反调试发现；捕获失败不等于不存在 TLS 会话。
- 只支持 64 位 PE EXE；不支持 DLL、注入启动方式；不做内存 dump。
- Sliver/Go 引擎当前只覆盖未 Garble 的构建，默认 Garble release 与 TLS 1.2 暂不支持；C2 端口从明文端点字符串提取，若载荷没有可读字符串，结果中的 C2 端口可能为空。
- 宿主机直接运行样本有风险：建议使用独立账号、限制网络/防火墙、事后检查清理；详见验证记录的限制。

验证记录见 `VERIFICATION.md`，对象与调用流程见 `模块讲解.md`。
