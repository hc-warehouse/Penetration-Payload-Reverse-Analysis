# 渗透载荷逆向解析规则

位置：`agent/payload_rules`。本目录保存规则页面数据、固定样本静态取钥规则、YARA 规则和只读验证脚本；不实现完整规则引擎或主机组件。

## 用途

- `rules.json` 汇总页面展示的规则与验证结论，供 `plugins/payload_rules` 只读展示；页面入口「载荷逆向规则」，不执行识别、提取或解密。
- `havoc_static_rules.json` 是主机组件可读取的固定样本静态规则：先按主模块 SHA-256 确认版本，再按静态指针链只读 `Instance->Config.AES`，以及按 `BCRYPT_KEY_DATA_BLOB` 结构扫描 TLS 候选。
- `sliver_static_rules.json` 是 Sliver 固定样本的静态取钥规则：按主模块 SHA-256 确认版本，扫描 Go 1.27.3 `crypto/tls.Conn` 结构，读取 in/out 两个应用流量 secret。
- `asyncrat_static_rules.json` 是 AsyncRAT 0.5.8 固定样本的静态取钥规则：按主模块 SHA-256 确认版本，在 lsass.exe 中按 Schannel `5lss` 结构扫描 TLS 1.0 主密钥候选。主密钥不在 AsyncRAT 进程内，这是由 Windows Schannel 密钥隔离决定的。
- `verify_havoc_static.py` 是 Havoc 规则验证工具，只调用只读进程内存接口，输出布尔值和长度，不输出密钥明文；它不作为生产主机组件。
- `verify_asyncrat_static.py` 是 AsyncRAT 规则的管理员验证工具；它被动抓包、只读 lsass.exe、解析 TLS 1.0 Finished 记录并验证候选主密钥；它不作为生产主机组件。

## 内容

`rules.json` 按工具分为 Havoc、Sliver、AsyncRAT，每个工具包含五组：

- 载荷识别规则；
- 网络特征筛选方法；
- 加密流程说明；
- 解密材料保存位置与提取规则；
- 解密方法及适用条件。

每个条目包含 `tone`、`status`、说明字段、来源和限制。`tone` 取值为 `verified`、`implemented`、`candidate`、`source`、`missing`，页面据此区分已实测、已实现、候选、源码依据和未提取。Havoc、Sliver 和 AsyncRAT 的 YARA 规则同时保存在 `havoc_demon_defensive.yar`、`sliver_implant_go.yar`、`asyncrat_client_dotnet.yar`，并与页面正文同步。

## Havoc 固定样本静态规则（2026-12-24）

固定样本为 `demon1.x64.exe`，SHA-256 `7406705AF7B8A0EFB3622BB45DF983D7FFC02E4C0589BD1FD732BE58B6359CAB`。详细规则见 `havoc_static_rules.json`。

1. **应用层 AES Key/IV：已通过只读内存验证。** 主模块 `.data` RVA `0x26418` 保存 `PINSTANCE Instance`；读取 8 字节得到指向栈上 `INSTANCE` 的指针；`Instance + 0x120` 是 32 字节 Key 的指针，`Instance + 0x128` 是 16 字节 IV 的指针。该偏移来自静态反汇编中多处 `AesInit` 调用，运行时仅跟随指针读取。验证时使用读到的 Key/IV 解密同一进程的初始元数据包，解密结果以包头部 AgentID 开始。
2. **TLS 1.3 traffic secret：已通过只读内存与 TLS 现场验证。** traffic secret 由 Windows Schannel/CNG 在进程内生成，不在 Demon 静态结构中；规则是在通过主模块摘要校验的进程内扫描 `BCRYPT_KEY_DATA_BLOB`（`KDBM`），按结构解析候选，再由中心用捕获的 TLS 记录做 AEAD 试解密。2026-12-24 在 Havoc C2 运行期间，只读扫描得到 3 个候选，被动抓包后其中 2 个分别匹配 server→client 和 client→server 的 TLS 1.3 应用记录；第 3 个候选未匹配本组记录。没有使用 Frida、Hook 或注入。
3. **YARA 识别规则：固定样本命中。** 2026-12-24 对 `demon1.x64.exe` 运行 `havoc_demon_defensive.yar`，规则主体和四项辅助特征均命中。该规则用于家族筛查，不能替代固定样本摘要校验。
4. **动态原型：不是组件规则。** `host_tls` 的 Frida spawn/Hook 方式只保留为历史验证参考；它通过动态插桩取得密钥材料，不符合当前主机组件取钥约束。

验证脚本用法：

```text
tools\python\python.exe agent\payload_rules\verify_havoc_static.py --pid <Havoc进程PID>
```

脚本需要读取目标进程的权限；规则数据不包含绝对运行时地址或密钥，只使用模块 RVA、结构偏移和相对规则文件路径。

## Sliver 固定样本静态规则（2026-12-24）

固定样本为 `sliver_https.exe`，SHA-256 `850604A9FAC78242D1B894A9D2E88C62F7325DE2F695A8B45DAF93341CB4601C`；构建信息为 Go 1.27.3，模块 `github.com/bishopfox/sliver (devel)`。详细规则见 `sliver_static_rules.json`。

- **Go TLS 应用流量 secret：已通过只读内存与 TLS 现场验证。** Go 1.27.3 的 `crypto/tls.Conn` 内有 `in`/`out` 两个 `halfConn`，各自在 `halfConn + 0x80` 保存 `trafficSecret` 切片，因此 `Conn + 0x208`（520）和 `Conn + 0x2A0`（672）分别是服务端→客户端和客户端→服务端的应用流量 secret 切片。规则扫描私有可读内存，查找间距 152 字节、长度同为 32 或 48 的切片头，校验 `isClient`、`isHandshakeComplete`、TLS 版本 `0x0304` 和 cipher suite 后读取候选。
- **现场验证结果：** 只读扫描找到 2 个存续 `tls.Conn` 对象、共 4 个 traffic secret，全部通过对应 TLS 1.3 抓包记录的 AEAD 校验；cipher suite 为 `0x1301`，解密明文包含 HTTP/1.1 请求和响应。没有使用 Frida、Hook 或注入。
- **覆盖范围：** 只提取当前 `tls.Conn` 保留的应用流量 secret；握手 traffic secret 不在该结构中留存。当前样本没有 `client_random`，中心通过 AEAD 试解密匹配。
- **YARA：** `sliver_implant_go.yar` 对固定样本匹配成功，对 `demon1.x64.exe` 和 `notepad.exe` 未匹配；它是家族候选规则，固定版本仍需 SHA-256。
- **动态原型：** `host_tls` 的 Frida Go Hook 方式只保留为历史验证参考，不作为主机组件规则。

## AsyncRAT 固定样本静态规则（2026-12-26，已验证）

固定样本为 `AsyncClient.exe`，SHA-256 `D5432D4D57574D70B9EFD7D59F0A8DE7B81B22E3E3E05FBDDF43A7952745909F`，46,080 字节；.NET Framework 4.0 客户端，PlatformTarget=x86，32BITREQUIRED，应用版本 0.5.8。详细规则见 `asyncrat_static_rules.json`。

- **识别：** `asyncrat_client_dotnet.yar`（`AsyncRAT_Client_DotNet`）使用 AsyncRAT 客户端类型名、`SslStream`、`ValidateServerCertificate` 和加载器等特征；固定样本命中，`demon1.x64.exe`、`sliver_https.exe`、`notepad.exe` 未命中。固定版本仍以主模块 SHA-256 为准。
- **TLS 1.0：** 现场协商 TLSv1.0、`ECDHE-RSA-AES256-SHA`（0xC014）；记录层为 AES-256-CBC + HMAC-SHA1、TLS 1.0 隐式 IV、Mac-then-Encrypt；TLS 内为 4 字节小端长度 + MessagePack，未发现额外应用层 AES。
- **主密钥位置：** Windows Schannel 的密钥隔离使 TLS 1.0 主密钥留在同机 `lsass.exe`，AsyncRAT 进程只保留 Schannel 句柄。规则的目标进程是 `lsass.exe`，不是 AsyncRAT 自身；主机组件需要管理员/SYSTEM 权限。
- **静态规则：** 只读 lsass.exe 已提交的私有内存，查找 `5lss`（`35 6C 73 73`）结构；检查结构长度和 TLS 版本，候选主密钥为 48 字节。中心再用捕获的 TLS 1.0 Finished 记录做 PRF、AES-256-CBC、HMAC-SHA1 验证；客户端和服务端两个方向都通过才接受。
- **宿主机验证结果：** 2026-12-26 在 Windows 11 Build 26300 宿主机以管理员身份临时关闭 LSA Protection 后完成验证。lsass 中共有 13 个 `5lss` 结构（12 个版本 0x0303、1 个版本 0x0301）；按偏移 0x1C 测试候选后，1 个 TLS 1.0 主密钥同时通过客户端和服务端 Finished 验证。未输出主密钥明文。
- **验证工具：** `verify_asyncrat_static.py`。它不需要 Frida、Hook 或注入；会用 APPDATA 重定向启动固定样本、被动 Npcap 抓包、只读 lsass.exe，并在 `finally` 中清理测试副本、Run 键和安装痕迹。管理员运行示例：

```text
tools\python\python.exe agent\payload_rules\verify_asyncrat_static.py --sample D:\myshare\AsyncClient.exe
```

该工具需要在提升的 PowerShell 中运行。宿主机验证前需临时关闭 LSA Protection（`RunAsPPL=0`、`RunAsPPLBoot=0`）并重启，否则 `OpenProcess(lsass.exe)` 会返回错误码 5；验证完成后应恢复为 2 并重启。在另一台测试 VM 上运行时，脚本默认按到 C2 服务端的路由选择本地抓包 IP，也可以用 `--capture-ip` 显式指定；有现成 pcap 时可使用 `--pcap <文件>` 只扫描 lsass 并验证。

- **会话匹配：** `5lss` 不提供 client_random；中心依靠 TLS 1.0 Finished 验证候选。ServerHello 当前带有 32 字节会话 ID，可作为后续会话缓存匹配的辅助标识。
- **YARA：** `asyncrat_client_dotnet.yar` 已在固定样本和三个负样本上完成静态匹配。
- **动态原型：** 现有 `host_tls` 仅支持 x64 的 Schannel/Go TLS 1.3，不是 AsyncRAT TLS 1.0 的最终取钥路径；本轮没有扩展该 Frida 引擎。

### AsyncRAT 多版本规则位置

当前分支另外为 AsyncRAT 0.5.3、0.5.4H、0.5.6A、0.5.6B、0.5.6D、0.5.7A、0.5.7B、0.5.8 建立了中心画像和主机扫描计划，位于 `center/version_catalog.json` 与 `center/plan_catalog.json`；这不是本文件中的固定样本 `asyncrat_static_rules.json` 的替换。八个版本的配置版本、目标哈希、计划目标和 5lss 引擎参数已做静态验证；现有 YARA 规则对八个样本均命中。重新生成后的 0.5.3 已完成真实动态验证：宿主载荷连接 VM 服务端，捕获 TLS 1.0/0xC014 会话，lsass 中 4 个 `5lss` 里 1 个 TLS 1.0 主密钥通过双方 Finished 验证；主机计划也返回对应 48 字节候选。0.5.4H–0.5.7B 和 0.5.8 本轮尚未逐一动态复验。详见 `center/ASYNC_RAT_VERSION_ANALYSIS.md`。

## Havoc 两层解密规则流程

2026-12-22 用现有 `host_tls` 抓包证据验证到初始元数据明文，流程仍写在 `rules.json` 的「Havoc 完整两层解密流程」：

1. TLS 1.3 traffic secret；现有历史抓包验证使用动态原型，生产静态规则见上。
2. 用 traffic secret 解 TLS 记录；去掉明文末尾 1 字节 TLS inner content type，按 HTTP `Content-Length` 重组请求。
3. 初始请求是 HTTP POST；包体头部 `magic` 为 `0xDEADBEEF`、`command` 为 `0x63`、`requestID` 为 0。
4. 应用层 Key/IV 也可从初始 HTTP body 偏移 20–51、52–67 取得；当前固定样本优先使用静态指针链。
5. 从偏移 68 起用 AES-256-CTR 解密，得到初始元数据明文；每个包发送时都用同一组 Key/IV 重新初始化 CTR。
6. 后续普通客户端包跳过 20 字节头部后用同一 Key/IV 解密；服务端任务格式来自源码，带任务载荷的样本尚未验证。

上述偏移均以当前固定构建为准，其他版本需重新核对。当前只验证到初始元数据明文，未完成后续命令/返回解析。

## 为新构建生成规则的方法

1. 先锁定二进制 SHA-256 和加载形式；不同版本、编译参数、是否注入或 shellcode 都会改变结论。
2. 用静态反汇编找 `DemonMain` 对全局 `Instance` 的赋值，确定主模块中的 Instance 引用位置；再从 `AesInit` 等调用点反推 `INSTANCE.Config.AES.Key/IV` 偏移。
3. 将偏移、结构长度、错误条件和版本摘要写入规则；不写入某次运行的堆地址。
4. 验证时只读目标进程，不使用 Frida、Hook、注入或运行观察来取钥；用初始元数据或捕获的流量完成密码学校验。
5. `BCRYPT_KEY_DATA_BLOB` 扫描结构由 Windows CNG 定义，可用于不同 Havoc 构建；候选仍须由中心用 TLS 记录做 AEAD 验证。
6. AsyncRAT：先核对固定样本 SHA-256 和配置；其 `.NET SslStream` 使用 Windows Schannel TLS 1.0。取钥目标应是同机 lsass.exe 中的 Schannel 主密钥结构，不能只扫 AsyncRAT 进程；结构偏移和 lsass 可读性需在当前 Windows 构建上用 `verify_asyncrat_static.py` 验证。

## 数据来源

- `agent/host_tls` 的 Havoc/Sliver TLS 会话密钥定位、Hook、验证实现及 `README.md`、`VERIFICATION.md`；
- `havoc_demon_defensive.yar`：项目内部调查规则，同步自 `research/research/havoc-demon/havoc_demon_defensive.yar`；
- Sliver 源码分析：`BishopFox/sliver` 提交 `42770b9b4fd47f2ad988cbcab95b3d3b4eb2b819`；
- AsyncRAT 源码分析：`NYAN-x-CAT/AsyncRAT-C-Sharp` 提交 `0f0cba4ec3985c38082c6abb3e1e01895120ffb6`，以及 2026-12-20 对 Win10 实验环境监听端口的 TLS 探测；
- 2026-12-26 对固定样本 `AsyncClient.exe` 的配置解密、TLS 1.0 现场抓包解析、`AsyncRAT_Client_DotNet` YARA 匹配、lsass Schannel 结构研究和验证工具实现；宿主机管理员验证通过（13 个 5lss 候选，1 个 TLS 1.0 主密钥匹配）；
- Havoc 源码：`payloads/Demon/src`、`teamserver/pkg/agent`、`teamserver/pkg/common` 中与 AES 和包结构相关的实现；
- 2026-12-22 对 `agent/data/host_tls/demon1.x64_20261220_190813_effd6b28` 现有抓包证据的两层解密验证；
- 2026-12-24 对固定样本 `demon1.x64.exe` 的静态反汇编、YARA 匹配、只读内存验证，以及 Havoc C2 运行期间的被动 TLS 1.3 抓包验证；
- 2026-12-24 对固定样本 `sliver_https.exe` 的 Go 1.27.3 DWARF 结构分析、YARA 匹配、只读内存扫描和 Sliver C2 运行期间的被动 TLS 1.3 抓包验证。

## 当前缺口

- 三种工具都没有完整的网络特征细化方法（报文长度、方向、时间间隔等）；AsyncRAT 仅做到按已校验进程、服务器/端口和 TLS 1.0 会话筛选。
- Havoc：应用层静态指针链和 TLS 的 KDBM 扫描规则均已验证；TLS 会话匹配（`client_random` 等）、带任务载荷的后续消息解密、host_tls 的 Frida 自动化替换尚未完成。
- Sliver 应用层消息结构、命令映射与操作解析未提取；静态规则只覆盖当前 `tls.Conn` 保留的应用流量 secret，握手 secret 不在该结构中留存；默认 Garble release 的静态结构规则尚未验证。
- AsyncRAT：TLS 1.0 主密钥静态规则、抓包解析和验证工具已实现，并已在 Windows 11 Build 26300 宿主机通过管理员只读验证；现有 `host_tls` 不支持 x86 进程和 TLS 1.0。AsyncRAT 的应用层命令/消息解析未实现；宿主机上的 LSA Protection 会阻止 lsass 读取，主机组件部署时需评估该权限和系统保护条件。
- 这不是完整的主机侧规则集：没有统一 schema 校验、版本下发、规则执行或错误回执接口。

## 使用与更新

页面读取 `rules.json`；修改规则后重新加载页面即可取得新数据。`havoc_static_rules.json`、`sliver_static_rules.json`、`asyncrat_static_rules.json` 和对应验证脚本通过命令行直接使用，不需要加载页面插件。修改 YARA 规则时需同时更新 `havoc_demon_defensive.yar`、`sliver_implant_go.yar`、`asyncrat_client_dotnet.yar` 和 `rules.json` 中的页面正文。
