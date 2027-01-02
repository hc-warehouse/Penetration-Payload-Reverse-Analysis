# 渗透载荷逆向分析模块

本分支为“版本感知扫描计划”实验分支：保留原有固定样本规则、解析器和测试页面，并新增中心版本画像/计划选择与主机通用 ScanPlan 执行器。详细状态见 `center/README.md` 和 `agent/scan_plan/README.md`。

本仓库整理以下模块的代码、规则数据、页面插件和验证记录：

1. **宿主机 TLS 会话密钥定位**
2. **渗透载荷逆向解析规则**
3. **密钥解析测试（测试版）**
4. **中心版本画像与扫描计划（实验）**
5. **主机通用扫描计划执行器（实验）**

当前内容以 Windows x64 载荷分析为主。仓库不包含真实样本、原始密钥材料、抓包文件和运行产生的证据。

## 模块一：宿主机 TLS 会话密钥定位

代码位置：

- `agent/host_tls/`
- `agent/main_host_tls.py`
- `plugins/tls_key/`

当前实现：

- 通过 Frida 在 Win11 宿主机启动样本，Havoc/Windows 样本走 Schannel/BCrypt Hook，Sliver/Go 样本走 Go `crypto/tls` Hook。
- 记录 TLS 会话密钥（traffic secret）在进程内的地址和角色，并保存验证所需的 TLS 记录证据。
- 页面入口为「TLS 密钥定位」。

状态说明：这个模块目前仍是 Frida 动态验证原型，用于定位、采集和验证密钥材料，不是“主机组件按静态规则只读内存取钥”的最终实现。静态取钥规则在模块二中。

详见：

- [模块 README](agent/host_tls/README.md)
- [模块验证记录](agent/host_tls/VERIFICATION.md)
- [模块讲解](agent/host_tls/模块讲解.md)

## 模块二：渗透载荷逆向解析规则

代码位置：

- `agent/payload_rules/`
- `plugins/payload_rules/`

当前实现：

- 页面入口为「载荷逆向规则」，只读展示识别、网络特征、加密流程、提取规则和解密方法。
- 固定样本静态规则：
  - Havoc：应用层 AES Key/IV（Instance 指针链）和 TLS 1.3 KDBM 内存扫描规则，均已完成现场验证。
  - Sliver：Go 1.27.3 `crypto/tls.Conn` 结构扫描规则，已完成现场验证。
  - AsyncRAT：0.5.8 x86 `.NET` 客户端的 TLS 1.0 主密钥规则，在同机 `lsass.exe` 中按 Schannel `5lss` 结构扫描，已完成管理员只读验证。
- YARA：
  - `havoc_demon_defensive.yar`
  - `sliver_implant_go.yar`
  - `asyncrat_client_dotnet.yar`

状态说明：Havoc、Sliver 和 AsyncRAT 的固定样本取钥规则均已完成验证。AsyncRAT 的主密钥不在载荷进程内，而在同机 `lsass.exe`；其规则需要管理员/SYSTEM，宿主机验证时还需要临时关闭 LSA Protection 并重启。AsyncRAT 的应用层命令/消息解析尚未实现。

详见：

- [模块 README](agent/payload_rules/README.md)
- [模块验证记录](agent/payload_rules/VERIFICATION.md)
- [模块讲解](agent/payload_rules/模块讲解.md)

## 模块三：密钥解析测试（测试版）

代码位置：

- `agent/key_parser/`
- `agent/main_key_parser.py`
- `plugins/key_parser_test/`

当前实现：

- 页面入口为「密钥解析测试」。上传现有 `havoc_static_rules.json`、`sliver_static_rules.json` 或 `asyncrat_static_rules.json` 规则包后，按规则固定样本的 SHA-256 查找已运行目标进程，只读解析密钥内容和位置。
- 支持 Havoc 指针链、Havoc TLS `KDBM`、Sliver Go `tls.Conn` 和 AsyncRAT lsass `5lss` 四条解析路径。
- 页面显示规则摘要、目标进程、密钥内容、结构位置、警告和限制，并支持下载 JSON 报告。
- 解析只读取目标进程或同机 lsass 内存，不启动样本、不使用 Frida/Hook/注入。

状态说明：这是测试版。Havoc 固定样本应用层 Key/IV 已通过只读解析和元数据校验；Havoc TLS `KDBM`、Sliver 和 AsyncRAT 的真实会话、页面实际渲染及宿主进程权限尚未完成端到端验证。测试版尚未接入流量解密。

详见：

- [模块 README](agent/key_parser/README.md)
- [模块验证记录](agent/key_parser/VERIFICATION.md)
- [模块讲解](agent/key_parser/模块讲解.md)

## 模块四：中心版本画像与扫描计划（实验）

代码位置：

- `center/`
- `center/main_center.py`

当前实现：

- 保存 Havoc 0.1–0.7、Sliver 0.0.1–1.0.0-beta 和 AsyncRAT 0.5.3–0.5.8 等版本画像。
- 根据中心静态分析 facts 匹配版本画像，再按画像选择主机扫描计划。
- AsyncRAT 新增配置版本探针，可从加密配置中恢复 `config_version`；当前已为 0.5.3–0.5.8 八个版本建立目标身份不同的扫描计划。
- 输出 `center-selection/1` 和 `scan-plan-bundle/1`；版本标签和计划到画像的映射留在中心侧。
- 当前有 Havoc、Sliver 各一个固定样本计划，以及 AsyncRAT 八个版本的扫描计划；早期 Havoc/Sliver 版本画像没有已验证取钥计划。

状态说明：实验实现。AsyncRAT 已实现加密配置静态探针，并完成 0.5.3–0.5.8 八个版本的静态规则验证；2027-01-01 至 2027-01-02 已在管理员权限、宿主载荷连接 VM 服务端的环境下完成全部八个版本的真实 TLS 1.0 抓包、lsass 取钥、Finished 验证和主机计划执行。Havoc/Sliver 仍依赖中心平台提供特征 facts。本分支未把该模块接入现有 DSH 页面。

详见：

- [模块 README](center/README.md)
- [模块验证记录](center/VERIFICATION.md)
- [AsyncRAT 版本静态对比](center/ASYNC_RAT_VERSION_ANALYSIS.md)
- [模块讲解](center/模块讲解.md)

## 模块五：主机通用扫描计划执行器（实验）

代码位置：

- `agent/scan_plan/`
- `agent/main_scan_plan.py`

当前实现：

- 读取中心下发的 `scan-plan`/`scan-plan-bundle`，按目标选择器校验进程身份，再按引擎和参数只读扫描内存。
- 支持指针链、KDBM、Go TLS、lsass 5lss 四个引擎。
- 主机不读取版本画像，不根据 family/version 分支，只回传 `plan_id` 和候选密钥。
- 引擎核心复用现有 `agent/key_parser/pipeline.py` 的只读实现。

状态说明：实验实现。未接入现有页面。2027-01-01 至 2027-01-02 已通过 `agent/main_scan_plan.py` 对真实运行的 AsyncRAT 0.5.3–0.5.8 八个版本宿主机载荷逐一执行对应计划，全部成功返回 1 个 48 字节 TLS 1.0 主密钥候选；对应 TLS 抓包/Finished 验证由现有 AsyncRAT 验证工具完成，结构地址一致。

详见：

- [模块 README](agent/scan_plan/README.md)
- [模块验证记录](agent/scan_plan/VERIFICATION.md)
- [模块讲解](agent/scan_plan/模块讲解.md)

## 目录

```text
agent/
  host_tls/                 TLS 密钥定位实现、Hook 和文档
  main_host_tls.py          TLS 密钥定位命令行入口
  payload_rules/            规则数据、静态规则、YARA、验证脚本和文档
  key_parser/               规则驱动的只读内存密钥解析测试实现和文档
  main_key_parser.py        密钥解析测试命令行入口
  scan_plan/                主机通用 ScanPlan 执行器（实验）
  main_scan_plan.py         主机 ScanPlan 命令行入口（实验）
  config.py                 配置（包含 HOST_TLS 相关参数）
  requirements.txt          Python 依赖
center/
  version_catalog.json      中心版本画像数据（实验）
  plan_catalog.json         中心扫描计划目录（实验）
  main_center.py            中心版本匹配/计划选择入口（实验）
  examples/                 版本识别 facts 示例
plugins/
  tls_key/                  「TLS 密钥定位」页面插件
  payload_rules/            「载荷逆向规则」页面插件
  key_parser_test/          「密钥解析测试」页面插件
  analysis/cordis.patch.yml 页面插件注册配置
```

## 运行与权限

- TLS 密钥定位需要安装 `frida`，并能启动目标 PE；输出目录会写入 `agent/data/host_tls/`。
- `agent/payload_rules/verify_havoc_static.py` 需要读取目标进程内存的权限，只做只读验证，不进行注入、Hook 或修改目标。
- `agent/payload_rules/verify_asyncrat_static.py` 需要管理员/SYSTEM 权限读取同机 `lsass.exe`，并需要 Npcap 被动抓包；宿主机启用 `RunAsPPL=2` 时需在隔离测试环境临时关闭 LSA Protection 并重启后验证，完成后恢复。
- 密钥解析测试需要先启动固定样本；Havoc/Sliver 读取目标样本进程，AsyncRAT 读取同机 `lsass.exe`。读取目标进程需要相应权限；AsyncRAT 需要管理员/SYSTEM，且 LSA Protection 需允许读取。
- 静态规则的地址、偏移和适用版本见各规则 JSON 中的 `fixed_build`、`identification` 和 `extractors`。

## 当前边界

- 宿主机 TLS 密钥定位仍是动态原型，不能作为最终主机组件取钥方案。
- Havoc/Sliver 的静态取钥规则只对各自的固定样本版本有效；其他构建需要重新静态分析。AsyncRAT 已建立 0.5.3–0.5.8 八个版本计划，均使用同一套 lsass `5lss` 引擎和 TLS 1.0 参数，区别主要是 payload 目标身份和版本映射。
- Sliver 静态规则只取得当前 `tls.Conn` 保留的应用流量 secret，不包含不再留存的握手 traffic secret。
- AsyncRAT 静态规则依赖同机 `lsass.exe` 的 5lss 结构和可读权限；LSA Protection 会阻止访问，生产主机组件需要单独处理这一前置条件。AsyncRAT 应用层命令/消息解析、网络特征细化尚未实现。
- AsyncRAT 0.5.3–0.5.8 已通过配置版本、目标哈希、架构、计划目标、引擎参数和 YARA 静态验证；重新生成后 Hosts 为 `127.0.0.1,192.168.18.130`。2027-01-01 至 2027-01-02 已完成全部八个版本的真实动态验证：宿主载荷连接 VM 服务端 `192.168.18.130`，捕获 TLS 1.0/0xC014 会话，每个版本 lsass 中各有 1 个 TLS 1.0 主密钥通过双方 Finished 验证；八个主机计划均返回 48 字节候选且结构版本为 `0x0301`、偏移 `0x1c`，结构地址与 Finished 验证一致。重新下载的 0.5.8 `AsyncClient.exe` 哈希和配置未变，验证通过，不需要重新生成载荷。
- 密钥解析测试页只完成部分解析路径验证，未接入流量解密；页面实际渲染、宿主进程权限、真实 Sliver/AsyncRAT 会话和 Havoc TLS KDBM 会话仍待验证。
- Havoc 后续命令/返回解析、Sliver 应用层消息解析、网络特征筛选仍未完成。
- 中心版本画像中的早期 Havoc/Sliver 版本识别条件依赖中心平台提供 facts，当前尚未用真实样本逐版本核验；这些早期版本也没有已验证的主机取钥计划。
- 主机 ScanPlan 执行器只做目标校验、引擎执行和候选回传，不做版本判断和流量验证；已对真实运行的 AsyncRAT 0.5.3–0.5.8 八个版本执行对应计划并返回候选，但尚未接入页面。
- 仓库中的规则和文档包含实验室环境下的样本哈希和测试地址；对外公开前请确认单位、导师和项目的脱敏要求。

## 不提交的内容

以下内容应在运行环境中保留，不要提交到仓库：

- 真实样本、测试上传文件
- `evidence.json`、`frida_messages.jsonl`、pcap、lsass 转储和密钥候选
- `agent/data/` 下的运行产物
- 页面运行时上传的规则包和生成的解析报告
- token、账号、日志、VM 凭据和本机绝对路径
- `node_modules`、工具目录、上游框架源码和虚拟机镜像
