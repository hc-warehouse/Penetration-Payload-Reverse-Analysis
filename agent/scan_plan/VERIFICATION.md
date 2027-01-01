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

## AsyncRAT 0.5.3 真实计划执行（2027-01-01）

在管理员权限、`RunAsPPL=0`、宿主载荷连接 VM 服务端的条件下，对重新生成的 0.5.3 载荷执行了 `plan-asyncrat-0.5.3`：

- 目标进程为测试时复制的 `AsyncRAT-payload.exe`，SHA-256 为 `17d3a36bc37bd5397c45bff39513401a28ba741e980cdf99a6cc8ba3071dbc86`；
- 主机计划报告状态 `succeeded`；
- payload 目标校验通过，架构为 x86；
- lsass 目标 PID 为 1716；
- `schannel-tls10-master-secret` 提取器状态 `succeeded`，返回 1 条候选；
- 候选长度 48 字节，结构版本 `0x0301`，结构地址 `0x26732c1d220`，密钥读取地址为结构地址 `+ 0x1c`；
- 同一结构地址在同步进行的 TLS 1.0 抓包验证中通过了客户端和服务端 Finished 校验。

验证使用的临时样本副本、临时报告和主密钥候选已删除；未写入仓库。

## 未验证或当前无法验证的内容

- 0.5.4H–0.5.7B 和 0.5.8 固定样本尚未用新执行器做本轮真实计划执行。
- 未重新启动 Havoc、Sliver 样本做新执行器的真实端到端取钥验证。
- 新执行器复用了现有 `key_parser/pipeline.py` 的引擎核心；该核心的既有真实样本验证记录仍见原模块文档。
- 未验证非固定摘要目标上的 `allowed_module_sha256` 缺失告警路径；当前样本计划都带摘要。
- 未验证多个 plan 的混合目标包；当前示例只有一个 plan。
- 未接入现有 DSH 页面。
