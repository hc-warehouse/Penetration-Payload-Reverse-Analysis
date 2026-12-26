# 验证记录

## 2026-12-26：AsyncRAT 固定样本静态规则与 TLS 1.0 现场验证

固定样本：`AsyncClient.exe`，SHA-256 `D5432D4D57574D70B9EFD7D59F0A8DE7B81B22E3E3E05FBDDF43A7952745909F`，46,080 字节，.NET Framework 4.0、PlatformTarget=x86、32BITREQUIRED，应用版本 0.5.8；配置中的主机为 `127.0.0.1,192.168.18.130`，端口为 `6606,7707,8808`。现场连接协商 TLS 1.0、`ECDHE-RSA-AES256-SHA`（0xC014）。

- 识别规则：新增 `asyncrat_client_dotnet.yar`（`AsyncRAT_Client_DotNet`），使用 `Client.Connection`、`Client.Algorithm`、`Client.Handle_Packet`、`InitializeSettings`、`ValidateServerCertificate`、`SslStream`、`ReadServertData` 等特征。固定样本命中；`demon1.x64.exe`、`sliver_https.exe`、`notepad.exe` 未命中。规则是家族候选规则，固定版本仍以 SHA-256 为准。
- 配置与网络：对样本的配置字段做离线解密核对，确认主机、端口、版本和 `Install=true`；对固定样本进行了一次现场启动和被动抓包，截获 TLS 1.0 握手和加密记录。由于样本 `Install=true`，验证启动使用 `APPDATA` 重定向到样本目录，并清理了测试产生的 Run 键、调度任务和副本；没有留下持久化。样本在 `D:\myshare` 中运行，验证结束后原样本未修改。
- 密钥位置：Windows Schannel 使用密钥隔离，TLS 握手和主密钥在同机 `lsass.exe` 中，AsyncRAT 进程只保留 Schannel 句柄。只读扫描 AsyncRAT 进程内存没有找到可用的 TLS 1.0 主密钥/写密钥；`5lss` 仅出现在 Schannel 镜像常量位置，而非载荷私有内存。因此规则目标设为同机 `lsass.exe`，不是 AsyncRAT 进程。
- 静态规则：新增 `asyncrat_static_rules.json`，按同机 lsass.exe 的可读私有内存扫描 `5lss` 结构（`35 6C 73 73`），结构长度 0x50、TLS 版本 0x0301，候选主密钥在结构偏移 0x1C、长度 48 字节。候选不直接视为成功，必须由中心用 TLS 1.0 Finished 记录做 PRF、AES-CBC、HMAC-SHA1 验证，两个方向都通过才接受。当前 `status` 为 `verified_read_only`。
- 解析与验证实现：新增 `asyncrat_tls10.py`，实现 TLS 1.0 抓包解析、TLS 1.0 PRF（MD5/SHA1）、136 字节 key_block、AES-256-CBC 解密、HMAC-SHA1、TLS 1.0 隐式 IV 和 Mac-then-Encrypt 的 Finished 校验。真实固定样本的捕获中解析出 1 条 TLS 1.0/C014 会话；合成 Finished 记录的正例通过、错误主密钥失败。真实 lsass 主密钥验证尚未执行。
- 验证入口：新增 `verify_asyncrat_static.py`。脚本需要管理员权限读取 lsass.exe，管理员运行示例：`tools\python\python.exe agent\payload_rules\verify_asyncrat_static.py --sample D:\myshare\AsyncClient.exe`。脚本会复制固定样本到 `AsyncRAT-payload.exe` 并重定向 APPDATA，启动样本、被动抓包、只读扫描 lsass、按 Finished 记录验证，最后清理测试副本和持久化。
- 宿主机管理员验证（2026-12-26）：宿主机为 Windows 11 Build 26300；Npcap 1.79 已安装，`npcap` 服务运行。初始 `RunAsPPL=2`、`RunAsPPLBoot=2`，读取 lsass 返回错误码 5；临时将两者设为 0 并重启后，验证脚本成功执行。输出要点：`capture_ip=192.168.18.1`，`lsass_pid=1648`，1 条 TLS 1.0/C014 会话（`192.168.18.1:59093 -> 192.168.18.130:7707`）；lsass 中 13 个 `5lss` 结构（版本 0x0303 共 12 个、0x0301 共 1 个），按偏移 0x1C 测试 13 个候选，`matches=1`；匹配的结构版本 0x0301，客户端和服务端 Finished 记录验证均通过。未输出主密钥明文。
- 环境提示：验证时宿主机临时关闭了 LSA Protection，验证完成后应恢复 `RunAsPPL=2`、`RunAsPPLBoot=2` 并重启。验证脚本已在读取 lsass 前增加提前检查、`--capture-ip` 自适应网卡选项和错误码 5 的提示。宿主机的 `RunAsPPL` 保护会阻止普通主机组件读取 lsass，这是 AsyncRAT 规则部署时必须单独评估的前置条件。
- 页面：`rules.json` 的 AsyncRAT 五组已更新，包含 YARA、网络/TLS、加密流程、lsass 5lss 已验证规则和 TLS 1.0 解密说明；AsyncRAT 的提取和解密项已标记为已验证。

## 2026-12-24：Sliver 固定样本静态规则与 TLS 现场验证

固定样本：`sliver_https.exe`，SHA-256 `850604A9FAC78242D1B894A9D2E88C62F7325DE2F695A8B45DAF93341CB4601C`；构建信息为 Go 1.27.3，模块 `github.com/bishopfox/sliver (devel)`，PE64，带 Go 符号和 DWARF（`cmd/compile -N -l`）。

- 静态结构依据：DWARF 中 `crypto/tls.Conn` 大小为 896 字节；`isClient` 偏移 16，`isHandshakeComplete`（`sync/atomic.Bool`，4 字节）偏移 40，`vers` 偏移 72，`cipherSuite` 偏移 100；`in` halfConn 偏移 392、`out` halfConn 偏移 544，每个 halfConn 152 字节；`trafficSecret` 切片在 halfConn 偏移 128，因此 Conn + 520 为服务端→客户端应用流量 secret 切片，Conn + 672 为客户端→服务端应用流量 secret 切片。
- 静态规则：在已通过主模块 SHA-256 校验的 Sliver 进程可读私有内存中，查找间距 152 字节、长度同为 32 或 48 的 Go 切片头；反推 Conn 基址并校验 `isClient == 1`、`isHandshakeComplete == 1`、`vers == 0x0304`、`cipherSuite` 在 `{0x1301,0x1302,0x1303}`，再读取两个切片指针指向的 traffic secret。规则不依赖 Hook、注入或运行观察。
- 现场验证：Sliver C2 的 8443 监听启动后，验证进程在隔离测试中启动样本，只读扫描目标进程，同时用 Npcap 被动抓包（未 Hook、未注入、未修改进程）。扫描找到 2 个存续 `tls.Conn` 对象，共 4 个应用流量 secret；全部 4 个 secret 均通过对应 TLS 1.3 记录的 AEAD 校验，覆盖两个方向（client→server 与 server→client）。ServerHello 显示 cipher suite `0x1301`（`TLS_AES_128_GCM_SHA256`）；解密明文包含 HTTP/1.1 202/204 响应以及 GET/POST 请求。
- 抓包中共有 3 条 TLS 流；2 个存续 `tls.Conn` 对应的 2 条流完成匹配，另 1 条较早的流在扫描时没有存续 `tls.Conn` 对象。该规则只覆盖当前 `tls.Conn` 保留的应用流量 secret，握手 traffic secret 不在该结构中留存。
- YARA：`agent/payload_rules/sliver_implant_go.yar`（规则 `Sliver_Implant_Go_Windows_x64`）对 `sliver_https.exe` 匹配成功；对 `demon1.x64.exe` 和 `notepad.exe` 未匹配。该规则是家族候选规则，固定样本仍以 SHA-256 识别。
- 规则数据：新增 `agent/payload_rules/sliver_static_rules.json`；`rules.json` 新增 Sliver YARA 和静态取钥条目，并把原 Frida Go Hook 条目改为动态验证原型；当前共 24 个条目，Sliver 五组条目数为 2/1/2/2/1，无重复 id。

## 2026-12-24：Havoc 固定样本静态规则、只读验证与 TLS 现场验证

固定样本：`demon1.x64.exe`，SHA-256 `7406705AF7B8A0EFB3622BB45DF983D7FFC02E4C0589BD1FD732BE58B6359CAB`。

- 静态反汇编确认：`Instance` 全局指针位于主模块 `.data` RVA `0x26418`；`PackageTransmitNow`、`PackageTransmitAll`、`TransportInit` 等调用点的 `AesInit` 从 `Instance + 0x120` 读取 Key 指针、从 `Instance + 0x128` 读取 IV 指针。源码中 `DemonMain` 将 `Instance` 指向栈上的 `INSTANCE`，`DemonRoutine` 不返回。
- 固定样本 YARA 匹配：`havoc_demon_defensive.yar`（业务副本 `agent/payload_rules/havoc_demon_defensive.yar`）对 `demon1.x64.exe` 命中，`$command_table`、`$export_name`、`$spawn64`、`$spawn32`、`$aes_sbox_prefix` 均出现。该规则仍是家族候选规则。
- 只读内存验证：为了给规则一个可读取的目标，验证时由同一 Python 验证进程启动样本，然后只调用 `OpenProcess`、`EnumProcessModules`、`ReadProcessMemory` 等只读接口；没有 Frida、Hook、注入或行为观察。多次运行均按 `module_base + 0x26418 -> Instance -> +0x120/+0x128` 取得 32 字节 Key 和 16 字节 IV。
- 应用层正确性校验：读到的 Key/IV 与同一进程 `Instance->MetaData` 初始包缓冲偏移 20–51、52–67 一致；用该 Key/IV 以 AES-256-CTR 解密偏移 68 之后内容，得到以包头部 AgentID 开头的元数据明文。未保存或输出密钥明文和主机元数据。
- 规则驱动验证脚本：`agent/payload_rules/verify_havoc_static.py` 从 `havoc_static_rules.json` 读取偏移和结构，验证结果为 `image_sha256_match=True`、`key_matches_metadata=True`、`iv_matches_metadata=True`、`metadata_agent_id_match=True`、`result=verified`。验证过程中修正了两处脚本问题：模块规则中 `rva` 地址没有参与计算；元数据验证函数误读了顶层规则而不是提取器配置。
- 规则数据：新增 `agent/payload_rules/havoc_static_rules.json`，包含固定样本摘要、应用层指针链、`BCRYPT_KEY_DATA_BLOB` 扫描结构和会话验证方式；同步生成 `havoc_demon_defensive.yar` 业务副本；`rules.json` 更新为 22 个条目，Havoc 五组条目数为 1/1/2/4/3，无重复 id。
- TLS 静态规则现场验证：Havoc C2 的 443 监听启动后，在隔离测试中由验证进程启动样本。随后只读扫描目标进程的可读私有内存，按 `KDBM` 结构取得 3 个 32 字节候选（算法名 `SHA256`）；同时在 VMnet2 上使用 Npcap 被动抓包，未 Hook、未注入、未修改进程。
- TLS 握手显示 TLS 1.3、cipher suite `0x1301`（`TLS_AES_128_GCM_SHA256`）。对捕获的 `application_data` 记录按 TLS 1.3 规则派生 key/IV、尝试方向和记录序号并用 AEAD tag 校验：3 个候选中 2 个通过，分别匹配 server→client 与 client→server 应用记录（分别匹配 3 条和 4 条）；第 3 个候选未匹配这组记录。匹配明文包含 HTTP/1.1 200 响应和 POST 请求，证明 KDBM 扫描规则和中心 AEAD 验证路径可用。
- 验证结果同步写入 `havoc_static_rules.json` 的 `tls-traffic-secret.validation` 和页面规则条目；没有保存或输出候选密钥明文。
- 环境限制：本机 DSH 工具进程对非子进程的 `PROCESS_VM_READ` 访问被拒绝（对 `notepad.exe` 同样返回错误 5），所以上述只读验证使用了由验证进程启动的目标；生产主机组件需要具备读取目标进程的权限。该权限限制不改变静态规则本身。

## 2026-12-22：页面滚动修复

用户页面在顶部截断且无法滚动。检查后确认 DSH 主列是固定高度、`overflow: hidden` 的容器，页面根节点如果没有自己的滚动区域，超出的内容会被裁掉。已在 `plugins/payload_rules/client.js` 的 `.pr-page` 增加 `height: 100%`、`min-height: 0`、`box-sizing: border-box`、`overflow-y: auto`、`overflow-x: hidden`，让规则页自身滚动。已重启项目 DSH 加载新的客户端 bundle；启动清单中的模块地址可取到包含该样式的新文件，规则接口返回 HTTP 200 且 YARA 字段 1491 字符。未进行浏览器人工点击检查。

## 2026-12-22：YARA 正文显示修正

代码块标题可见但正文没有显示在用户页面上。为绕开该显示问题，把 `havoc-yara` 的 YARA 正文从 `snippet.text` 移到 `fields` 第一项“YARA 规则正文”，保留原始换行，由普通字段渲染路径显示；页面客户端未改，刷新页面即可读取新数据。接口核对：字段名存在，正文长度 1491 字符，首行为 `import "pe"`。代码块渲染代码仍保留，供后续使用。

## 2026-12-22：Havoc 两层解密规则流程（现有抓包证据）

使用现有目录 `agent/data/host_tls/demon1.x64_20261220_190813_effd6b28` 的 `evidence.json` 做只读离线验证；没有重新运行样本、虚拟机或 LLM，也没有记录密钥明文。

- 6 个密钥地址去重为 3 个 traffic secret；其中 2 个 secret（各重复导入两次）能解出 TLS 记录，第 3 个 secret 在这组记录中未匹配到记录。
- 24 条 TLS 记录中，12 条客户端应用记录可重组为 6 个 HTTP POST；11 条服务端应用记录为 HTTP 响应；另有 1 条服务端握手记录（inner content type `0x16`）。
- 去掉 TLS 明文末尾 1 字节 inner content type 后，按 HTTP `Content-Length` 重组：初始 POST 的 body 为 412 字节，后续 5 个 POST 的 body 均为 20 字节。
- 初始 POST 的 412 字节 body：偏移 0 为长度字段，偏移 4 为 `0xDEADBEEF`，偏移 8 为 AgentID，偏移 12 为 command `0x63`，偏移 16 为 requestID `0`。
- 同一 body 偏移 20–51 为 32 字节应用层 AES Key，偏移 52–67 为 16 字节 IV；偏移 68 起用 AES-256-CTR 解密，得到 344 字节初始元数据明文，可识别 AgentID、主机名、用户名、进程路径等字段，未保存或输出密钥明文。
- 后续 5 个客户端 POST 的 20 字节 body 均为 `magic=0xDEADBEEF`、command `0x01` 的头部；后续 10 个服务端响应 body 为 12 字节（command `0x0a`、payload 长度 0），未出现带任务载荷的应用层密文，因此后续命令与响应的应用层解密未验证。
- `rules.json` 可解析，共 3 个工具、21 个条目、无重复 id；Havoc 五组条目数为 1/1/2/3/3。
- 运行中的项目 DSH API `GET /api/payloadRules/list` 返回 HTTP 200，包含 `havoc-decryption-flow`，状态为“已验证到初始元数据”。

## 2026-12-21：规则数据与只读页面

- `rules.json` 可被 Python 解析；Havoc、Sliver、AsyncRAT 三个工具均包含 `identification`、`network`、`encryption`、`extraction`、`decryption` 五组，当前共 21 个条目；每个条目包含非空的 `id`、`title`、`tone`、`status`、`fields`。
- Havoc 的 YARA 规则正文与 `research/research/havoc-demon/havoc_demon_defensive.yar` 去掉末尾换行后的内容一致（1491 字符）。
- `plugins/payload_rules/client.js` 和 `plugins/payload_rules/host.ts` 通过 Node 语法检查；`package.json` 导出 `./host.ts`、`./client`，并声明 `dsh.client.platform=web`。
- 用 Node 直接加载 `host.ts` 并模拟 Cordis 上下文，调用 `/api/payloadRules/list` 返回 HTTP 200、`ok=true`。
- 用 Node VM 模拟浏览器模块装载器加载 `client.js`，确认模块 id 为 `@auto-reverse/payload-rules`，且向侧边栏与主视图各注册一次 `payload-rules`。
- 解析 `plugins/analysis/cordis.patch.yml`，`insert` 列表已包含 `payload-rules`，位于 `tls-key-hunter` 之后。
- 项目 DSH 已在 2026-12-21 重启；页面启动清单包含 `@auto-reverse/payload-rules`，接口可读取；未进行浏览器人工点击或视觉检查。

## 当前限制

- 页面只展示规则，不执行识别、提取或解密；上述 Havoc 两层解密是离线验证，不是 host_tls 页面或中心解密管线的自动功能。
- Havoc 的应用层 Key/IV 静态指针链和 TLS 静态 KDBM 扫描均已通过验证；还没有采集 TLS 会话匹配标识（如 `client_random`），后续命令与返回未验证。
- 网络特征细化方法、Sliver 应用层消息解析和 AsyncRAT 的命令/消息解析仍未实现；AsyncRAT 的 TLS 1.0 主密钥静态规则和验证工具已实现并通过管理员宿主机验证；Sliver 静态规则只覆盖当前 `tls.Conn` 的应用流量 secret，不能取得已丢弃的握手 secret；没有统一的主机组件或规则下发接口。
- 规则数据是当前材料的快照；新增或修改规则需要同步维护 `rules.json`、`havoc_static_rules.json` 和 YARA 规则，当前没有自动同步机制。
