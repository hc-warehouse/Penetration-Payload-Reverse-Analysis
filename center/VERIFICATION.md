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

## AsyncRAT 全版本真实动态验证（2027-01-01 至 2027-01-02）

当前执行进程是管理员，`RunAsPPL=0`、`RunAsPPLBoot=0`，Npcap 服务运行。宿主机 `VMnet2` 地址为 `192.168.18.1`，VM 服务端地址为 `192.168.18.130`。

宿主载荷、VM 服务端、管理员权限的 Npcap 抓包和 lsass 只读扫描均已完成。每个版本都执行了同一套验证：

1. 启动宿主机载荷测试副本，等待它连接 VM 上的对应版本服务端；
2. 在宿主机 VMnet2 上抓取 TLS 1.0 会话；
3. 扫描宿主机 `lsass.exe` 的 `5lss` 结构；
4. 用 TLS 客户端/服务端 Finished 记录验证候选主密钥；
5. 通过中心选择对应版本的 `lsass_5lss_scan_v1` 计划，并由 `agent/main_scan_plan.py` 对真实目标执行；
6. 核对主机计划返回的结构地址与 Finished 验证匹配的结构地址。

| 版本 | 样本 | 实测 TLS 会话（宿主机 → VM） | 5lss 0x0303 / 0x0301 | 候选 / 匹配 | 主机计划返回结构地址 |
|---|---|---|---:|---:|---|
| 0.5.3 | `Client0.5.3.exe` | `192.168.18.1:64973 → 192.168.18.130:23011` | 3 / 1 | 4 / 1 | `0x26732c1d220` |
| 0.5.4H | `Client0.5.4H.exe` | `192.168.18.1:52037 → 192.168.18.130:23021` | 4 / 1 | 5 / 1 | `0x267326d37a0` |
| 0.5.6A | `Client0.5.6A.exe` | `192.168.18.1:60411 → 192.168.18.130:23032` | 5 / 1 | 6 / 1 | `0x26732cdd980` |
| 0.5.6B | `Client0.5.6B.exe` | `192.168.18.1:61784 → 192.168.18.130:23042` | 4 / 1 | 5 / 1 | `0x26732cdded0` |
| 0.5.6D | `AsyncClient0.5.6D.exe` | `192.168.18.1:59315 → 192.168.18.130:23052` | 4 / 1 | 5 / 1 | `0x26732cdeb00` |
| 0.5.7A | `AsyncClient0.5.7A.exe` | `192.168.18.1:56380 → 192.168.18.130:23062` | 5 / 1 | 6 / 1 | `0x26732c207e0` |
| 0.5.7B | `AsyncClient0.5.7B.exe` | `192.168.18.1:49948 → 192.168.18.130:23072` | 5 / 1 | 6 / 1 | `0x267327681a0` |
| 0.5.8 | `AsyncClient.exe` | `192.168.18.1:63857 → 192.168.18.130:7707` | 6 / 1 | 7 / 1 | `0x267327689c0` |

每个版本的结果均为：

- TLS 1.0、cipher `0xC014`；
- 每个候选集只有一个 TLS 1.0 主密钥候选通过客户端和服务端 Finished 记录验证；
- 匹配偏移均为 `0x1c`，主密钥长度为 48 字节；
- 对应主机计划均返回 `succeeded`，目标 SHA-256、进程身份和 x86 架构校验通过；
- 主机计划返回 1 个 48 字节候选，结构版本 `0x0301`，结构基址与 Finished 验证一致，Key 地址为结构基址 `+ 0x1c`。

### 0.5.8 重新下载载荷的结论

重新下载的 `AsyncClient.exe` SHA-256 仍为：

```text
d5432d4d57574d70b9efd7d59f0a8de7b81b22e3e3e05fbddf43a7952745909f
```

配置仍为：

```text
Hosts: 127.0.0.1,192.168.18.130
Ports: 6606,7707,8808
```

它已成功连接 VM 服务端 `192.168.18.130:7707`，并通过同上验证流程，现有 `plan-asyncrat-fixture-current` 规则有效，不需要重新生成载荷。

### 启动时间注意

0.5.4H 和 0.5.6A 包含 `CheckMiner`，启动时会通过 WMI 枚举命令行，首次连接大约需要 2 分钟。使用 90 秒等待窗口会误判为“未连接”；使用 300 秒等待窗口后均验证成功。0.5.6B、0.5.6D、0.5.7A、0.5.7B 和 0.5.8 的验证无需同样长的启动等待。

验证使用的临时样本副本、临时报告和候选密钥均已删除；原始样本未修改。抓包校验工具及主机计划的终端摘要和仓库文档未写入主密钥明文。

## 尚未完成或需要注意的内容

- 宿主机 `RunAsPPL`、`RunAsPPLBoot` 当前仍为 0，全部验证结束后应恢复为 2 并重启。
- 早期 Havoc 0.1–0.7、Sliver 0.0.1–1.0.0-beta 画像中的特征条件尚未逐版本用真实样本核验；Havoc/Sliver 也没有自动 facts 探针。
- 早期 Havoc/Sliver 版本没有取钥计划。
- 未接入现有中心平台或 DSH 页面。
- 本轮没有验证 AsyncRAT 应用层命令/消息解析；验证目标是 TLS 1.0 主密钥提取规则。
