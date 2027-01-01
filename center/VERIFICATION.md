# 中心版本画像与扫描计划验证记录

## 已执行的检查

2027-01-01 在项目环境执行：

```powershell
tools\python\python.exe -m unittest discover -s center\tests
```

结果：9 个测试通过。覆盖：

- 三个现有固定样本的精确 SHA-256 画像匹配；
- 精确哈希优先于特征画像；
- Havoc 0.1–0.7 的逐级特征条件；
- Sliver 0.0.1–1.0.0-beta 的逐级特征条件；
- AsyncRAT 0.5.3–0.5.8 的 `config_version` 条件；
- AsyncRAT 八个版本都能由配置版本选中一个 `lsass_5lss_scan_v1` 计划；
- AsyncRAT 配置字段解析的版本、端口和主机提取；
- 识别到版本但无扫描计划时返回 `identified_without_plan`；
- 人工 profile 选择。

另外执行了示例 CLI：

- `facts_havoc_0.5.json`：识别 `havoc-0.5`，返回 `identified_without_plan`。
- `facts_havoc_fixture.json`：识别 Havoc 固定样本画像，生成 `plan-havoc-fixture-current` 计划包。
- `facts_asyncrat_0.5.8.json`：使用 `config_version=0.5.8` 识别 AsyncRAT 0.5.8，生成 `plan-asyncrat-fixture-current` 计划包。
- `facts_sliver_0.0.5.json`：识别 `sliver-0.0.5`，返回 `identified_without_plan`。

## AsyncRAT 多版本静态验证

对重新生成的 8 个版本样本执行：

```powershell
tools\python\python.exe center\verify_asyncrat_versions.py --samples D:\myshare
```

结果：8/8 `verified_static`，0 失败。重新生成的样本为 `Client0.5.3.exe`、`Client0.5.4H.exe`、`Client0.5.6A.exe`、`Client0.5.6B.exe`、`AsyncClient0.5.6D.exe`、`AsyncClient0.5.7A.exe`、`AsyncClient0.5.7B.exe` 和 `AsyncClient.exe`；它们的配置 Hosts 均为 `127.0.0.1,192.168.18.130`。每个样本都验证了：

- 从加密配置解出的版本与画像版本一致；
- 样本 SHA-256、x86 架构与计划 payload 目标一致；
- 画像选中的计划都存在；
- 计划目标包含同机 `lsass.exe`；
- 提取器为 `lsass_5lss_scan_v1`，TLS 版本白名单包含 TLS 1.0（0x0301），主密钥偏移为 `0x1c`、长度为 48 字节。

同时验证了现有 `AsyncRAT_Client_DotNet` YARA 规则对全部 8 个样本都命中。

源标签比较还确认，0.5.3、0.5.4H、0.5.6A、0.5.6B、0.5.6D、0.5.7A、0.5.7B、0.5.8 的 `ClientSocket.cs` 均调用：

```csharp
SslClient.AuthenticateAsClient(..., SslProtocols.Tls, false);
```

即源码路径都请求 TLS 1.0；配置解密都使用同一套 `Aes256`（PBKDF2-HMAC-SHA1，50000 次，HMAC-SHA256|IV|密文）。

## AsyncRAT 0.5.3 真实动态验证（2027-01-01）

当前执行进程是管理员，`RunAsPPL=0`、`RunAsPPLBoot=0`，Npcap 服务运行。宿主机 `VMnet2` 地址为 `192.168.18.1`，VM 服务端地址为 `192.168.18.130`。

对重新生成的 0.5.3 载荷 `Client0.5.3.exe`（SHA-256 `17d3a36bc37bd5397c45bff39513401a28ba741e980cdf99a6cc8ba3071dbc86`）执行真实 TLS 抓包和 lsass 只读扫描，结果：

- 宿主机载荷实际连接到 VM 服务端；
- 捕获到一条 TLS 1.0、cipher `0xC014` 的会话；
- lsass 中找到 4 个 `5lss` 结构：3 个 TLS 1.2（`0x0303`）、1 个 TLS 1.0（`0x0301`）；
- 对 4 个候选测试后，1 个 TLS 1.0 主密钥通过客户端和服务端 Finished 记录验证；
- 匹配结构版本为 `0x0301`，主密钥偏移为 `0x1c`；
- 抓包校验工具和主机计划的终端摘要未输出主密钥明文；主机计划临时报告中的密钥候选已删除，未写入仓库或文档。

第二次保留目标进程的验证中，捕获会话为宿主机 `192.168.18.1` 到 VM `192.168.18.130:23012`，同样得到 4 个 `5lss` 结构、1 个 TLS 1.0 Finished 验证匹配，结构地址为 `0x26732c1d220`。随后使用中心计划 `plan-asyncrat-0.5.3` 和主机模块 `agent/main_scan_plan.py` 对目标 PID 执行：

- 计划状态：`succeeded`；
- 提取器 `schannel-tls10-master-secret`：`succeeded`，返回 1 个候选；
- 主密钥候选长度 48 字节；
- 结构版本 `0x0301`，结构地址 `0x26732c1d220`，读取地址为结构基址 `+ 0x1c`；
- 目标进程 SHA-256 与计划中的新 0.5.3 哈希一致。

本次验证使用临时样本副本和临时报告，验证后已删除；原始 `Client0.5.3.exe` 未修改。0.5.8 固定样本未在本轮重新执行；0.5.4H–0.5.7B 尚未逐一启动验证。

## 未验证或当前无法验证的内容

- 0.5.4H、0.5.6A、0.5.6B、0.5.6D、0.5.7A、0.5.7B 尚未逐一启动服务端/载荷做动态验证。
- 0.5.8 固定样本的既有真实取钥验证仍以原 `agent/payload_rules/VERIFICATION.md` 和 `agent/key_parser/VERIFICATION.md` 记录为准；本轮没有重做 0.5.8 动态验证。
- 早期 Havoc 0.1–0.7、Sliver 0.0.1–1.0.0-beta 画像中的特征条件尚未逐版本用真实样本核验；Havoc/Sliver 也没有自动 facts 探针。
- 早期 Havoc/Sliver 版本没有取钥计划。
- 未接入现有中心平台或 DSH 页面。
- 当前宿主机的 `RunAsPPL`、`RunAsPPLBoot` 仍为 0，验证全部完成后需要恢复为 2。
