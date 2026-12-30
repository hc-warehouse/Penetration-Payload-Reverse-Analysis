# 主机扫描计划执行器验证记录

## 已执行的检查

2026-12-30 在项目环境执行：

```powershell
tools\python\python.exe -m unittest discover -s agent\scan_plan\tests
```

结果：7 个测试通过。覆盖：

- 单计划转计划包；
- 中心 `plan_catalog.json` 中每个计划都能通过主机计划和引擎校验；
- 拒绝未知引擎；
- 拒绝指向不存在目标角色的 extractor；
- 拒绝重复目标角色；
- 通过注入的假引擎验证计划执行、密钥记录和结果汇总；
- 无候选时返回 empty 状态。

另外对 `agent/main_scan_plan.py` 做了 CLI 冒烟：

- 使用生成的 Havoc 固定样本计划包和一个不存在的 PID，返回结构化的失败报告，未发生未捕获异常。
- 未打开真实样本进程，未产生真实密钥。

## 未验证或当前无法验证的内容

- 未重新启动 Havoc、Sliver、AsyncRAT 样本做新执行器的真实端到端取钥验证。
- 新执行器复用了现有 `key_parser/pipeline.py` 的引擎核心；该核心的既有真实样本验证记录仍见原模块文档，但不等于新执行器的目标解析和报告封装已经完成同类验证。
- 未验证非固定摘要目标上的 `allowed_module_sha256` 缺失告警路径；当前固定样本计划都带摘要。
- 未验证多个 plan 的混合目标包；当前示例只有一个 plan。
- 未接入现有 DSH 页面。
