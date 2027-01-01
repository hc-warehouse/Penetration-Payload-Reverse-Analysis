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

对 `D:\myshare` 中的 8 个版本样本执行：

```powershell
tools\python\python.exe center\verify_asyncrat_versions.py --samples D:\myshare
```

结果：8/8 `verified_static`，0 失败。每个样本都验证了：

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

## 未验证或当前无法验证的内容

- 当前进程不是管理员，且 `RunAsPPL=2`，无法读取 lsass；因此尚未在本次执行中重新对每个版本完成管理员权限下的真实 TLS 会话取钥。
- 新版本样本的配置分别指向不同的服务器证书，当前环境没有这些服务器证书对应的私钥或运行中的 C2，无法为本轮样本建立 TLS 1.0 会话。
- 早期 Havoc 0.1–0.7、Sliver 0.0.1–1.0.0-beta 画像中的特征条件尚未逐版本用真实样本核验；Havoc/Sliver 也没有自动 facts 探针。
- 早期 Havoc/Sliver 版本没有取钥计划。
- 未接入现有中心平台或 DSH 页面。
- 未把候选密钥与 TLS/应用层流量做交叉验证；这属于中心后续流程。
- 0.5.8 固定样本的既有真实取钥验证仍以原 `agent/payload_rules/VERIFICATION.md` 和 `agent/key_parser/VERIFICATION.md` 记录为准；本轮没有重做动态验证。
