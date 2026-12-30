# 中心版本画像与扫描计划验证记录

## 已执行的检查

2026-12-30 在项目环境执行：

```powershell
tools\python\python.exe -m unittest discover -s center\tests
```

结果：8 个测试通过。覆盖：

- 三个现有固定样本的精确 SHA-256 画像匹配；
- 精确哈希优先于特征画像；
- Havoc 0.1–0.7 的逐级特征条件；
- Sliver 0.0.1–1.0.0-beta 的逐级特征条件；
- AsyncRAT 0.5.8 的 `.NET` 版本条件；
- 版本候选到扫描计划的选择；
- 识别到版本但无扫描计划时返回 `identified_without_plan`；
- 人工 profile 选择。

另外执行了示例 CLI：

- `facts_havoc_0.5.json`：识别 `havoc-0.5`，返回 `identified_without_plan`。
- `facts_havoc_fixture.json`：识别 Havoc 固定样本画像，生成 `plan-havoc-fixture-current` 计划包。
- `facts_asyncrat_0.5.8.json`：识别 AsyncRAT 0.5.8，生成 `plan-asyncrat-fixture-current` 计划包。
- `facts_sliver_0.0.5.json`：识别 `sliver-0.0.5`，返回 `identified_without_plan`。

## 未验证或当前无法验证的内容

- 未从真实 PE 自动提取任意版本的 facts；版本识别条件需要中心平台提供静态分析事实。
- 早期 Havoc 0.1–0.7、Sliver 0.0.1–1.0.0-beta 画像中的特征条件尚未逐版本用真实样本核验。
- 没有为早期版本生成取钥计划，因此未验证早期版本的主机扫描。
- 未接入现有中心平台或 DSH 页面。
- 未把候选密钥与 TLS/应用层流量做交叉验证；这属于中心后续流程。
- 没有运行真实载荷进程，也没有重新验证固定样本主机端到端取钥；现有固定样本验证仍以原 `agent/key_parser/VERIFICATION.md` 和规则模块记录为准。
