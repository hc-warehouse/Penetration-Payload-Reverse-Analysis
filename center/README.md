# 中心版本画像与扫描计划

位置：`center/`；入口：`center/main_center.py`。

用途：把“识别载荷版本”和“选择主机取钥计划”放在中心侧。中心读取版本画像和识别 facts，输出主机可直接执行的 `scan-plan-bundle`；主机不接收版本判断逻辑。

本模块是实验分支实现，不替代现有 `agent/payload_rules/` 固定样本规则，也不把早期版本的未知偏移当作已验证规则使用。

## 输入输出

- `center/version_catalog.json`：版本画像。包含 family、version、variant、识别 facts 条件、支持状态、是否具备取钥计划。
- `center/plan_catalog.json`：中心维护的扫描计划。当前包含 Havoc、Sliver 各一个固定样本计划，以及 AsyncRAT 0.5.3–0.5.8 八个版本的扫描计划。
- `--facts`：中心静态分析产出的 facts JSON；不是主机内存读取结果，也不是样本二进制。
- `--profile`：人工指定 `profile_id`，用于联调或人工确认。
- 输出：`center-selection/1` JSON，包含版本候选、支持的画像、缺少计划的画像、`plan_profiles` 映射和 `scan_plan_bundle`。
- `--bundle-out`：仅写出选中的扫描计划包，供主机入口使用。

## 版本画像和 facts 契约

画像匹配支持以下 facts：

- `sha256`：样本或主模块摘要，命中 `exact_sha256` 时具有最高优先级。
- `family`：`havoc`、`sliver`、`asyncrat`。
- `architecture`：`x64`、`x86`。
- `features`：中心静态分析得出的版本特征数组，例如 `host_rotation`、`service_payload`、`socks5`。
- `go_version`：Go 样本构建版本，用于中心扩展 Sliver 画像。
- `config_version`：从 AsyncRAT 加密配置 `Version` 字段静态解密得到的应用版本，例如 `0.5.4H`。

画像的 `detection` 使用 `all`、`any`、`none` 三段条件；每条条件支持 `eq`、`in`、`contains`、`exists`。

当前版本画像中，Havoc 和 Sliver 早期版本使用 `features` 的逐级特征条件；这些特征是依据版本发布记录整理的候选条件，不能替代中心对具体样本的静态验证。AsyncRAT 版本画像使用 `config_version` 与精确 SHA-256。

AsyncRAT 的配置版本由 `center/main_asyncrat_probe.py` 静态解析样本中的加密配置字段得到。这个探针只在中心侧运行，主机侧不使用它。

## 当前扫描计划

当前 `plan_catalog.json` 包含：

- `plan-havoc-fixture-current`：Havoc 固定样本规则。
- `plan-sliver-fixture-current`：Sliver 固定样本规则。
- `plan-asyncrat-fixture-current`：AsyncRAT 0.5.8 固定样本规则。
- `plan-asyncrat-0.5.3`、`plan-asyncrat-0.5.4H`、`plan-asyncrat-0.5.6A`、`plan-asyncrat-0.5.6B`、`plan-asyncrat-0.5.6D`、`plan-asyncrat-0.5.7A`、`plan-asyncrat-0.5.7B`：从 0.5.3–0.5.7B 版本载荷配置和现有 `lsass_5lss_scan_v1` 引擎建立的静态规则。

AsyncRAT 各版本规则都使用同一套只读 lsass `5lss` 引擎，区别在于 payload 目标身份（文件名、SHA-256）和版本映射；主密钥读取参数没有按版本变化。每个计划仍由中心按版本画像精确选择，主机不判断版本。

Havoc 和 Sliver 的固定样本画像当前标记为 `version: unresolved`，因为现有证据没有把这两个固定样本绑定到某个官方版本号；它仍然可以通过精确哈希选中现有计划。

Havoc 0.1–0.7、Sliver 0.0.1–1.0.0-beta 画像已建立，但当前没有经过验证的扫描计划，因此识别后会返回 `identified_without_plan`。不能把当前固定样本的偏移直接套用到这些早期版本。

## 运行

在仓库根目录运行：

```powershell
tools\python\python.exe center\main_center.py `
  --facts center\examples\facts_havoc_fixture.json `
  --bundle-out center\examples\havoc.bundle.json
```

从 AsyncRAT 样本静态生成版本 facts：

```powershell
tools\python\python.exe center\main_asyncrat_probe.py `
  --sample D:\myshare\AsyncRAT-v0.5.6D.exe `
  --out center\examples\facts_asyncrat_0.5.6D.json
```

人工指定已知画像：

```powershell
tools\python\python.exe center\main_center.py `
  --profile asyncrat-0.5.8 `
  --bundle-out center\examples\asyncrat.bundle.json
```

静态校验本地 AsyncRAT 版本样本的配置、画像和计划一致性（不读取 lsass）：

```powershell
tools\python\python.exe center\verify_asyncrat_versions.py --samples D:\myshare
```

`--bundle-out` 生成的文件只包含 `scan-plan-bundle`，可交给：

```powershell
tools\python\python.exe agent\main_scan_plan.py --plan center\examples\havoc.bundle.json
```

## 当前边界

- AsyncRAT 已实现加密配置的静态版本探针，并完成 0.5.3–0.5.8 八个样本的配置版本、画像和计划目标一致性校验。
- AsyncRAT 的 8 个版本计划共享同一个 `lsass_5lss_scan_v1` 引擎；2027-01-01 至 2027-01-02 已对宿主载荷连接 VM 服务端的 0.5.3–0.5.8 全部版本完成真实 TLS 1.0 抓包、lsass 取钥、Finished 验证和主机计划执行验证；重新下载的 0.5.8 样本也验证通过，不需要重新生成。
- 早期 Havoc/Sliver 版本只有画像和候选识别条件，没有已验证的取钥计划。
- Havoc/Sliver 固定样本画像当前标记为 `version: unresolved`，不能把固定样本偏移直接套用到其早期版本。
- 主机只返回候选密钥和位置；TLS/应用层流量验证、版本确认和会话绑定仍由中心完成。
- 没有把本模块接入现有 DSH 页面或现有 `key_parser_test` 上传接口；页面仍按原有固定规则使用。

AsyncRAT 版本差异、配置差异和规则映射详见 `center/ASYNC_RAT_VERSION_ANALYSIS.md`。
