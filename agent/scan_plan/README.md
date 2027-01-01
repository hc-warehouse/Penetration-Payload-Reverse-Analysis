# 主机通用扫描计划执行器

位置：`agent/scan_plan/`；入口：`agent/main_scan_plan.py`。

用途：执行中心选择并下发的 `scan-plan` 或 `scan-plan-bundle`，校验目标进程身份，调用通用扫描引擎，返回候选密钥和位置。主机不读取版本画像，也不根据 family/version 选择分支。

本模块是实验分支实现；现有 `agent/key_parser/` 测试解析器及其固定规则结果保留不变。

## 主机输入

```json
{
  "schema": "scan-plan-bundle/1",
  "bundle_id": "center-bundle-...",
  "plans": [
    {
      "schema": "scan-plan/1",
      "plan_id": "plan-havoc-fixture-current",
      "targets": [
        {
          "role": "payload",
          "kind": "process",
          "process_name": "demon1.x64.exe",
          "allowed_module_sha256": ["..."],
          "architecture": "x64"
        }
      ],
      "extractors": [
        {
          "id": "app-aes-key-iv",
          "engine": "module_pointer_chain_v1",
          "target": "payload",
          "params": {}
        }
      ]
    }
  ]
}
```

目标角色和引擎由中心选择；主机只校验并执行。`target_pid`/`--pid` 默认只覆盖 `payload` 角色；如果计划没有 `payload`，且只有一个普通进程目标，则覆盖该目标。

## 支持的引擎

- `module_pointer_chain_v1`：按参数读取指针链和内存材料（现有 Havoc 应用层规则参数）。
- `bcrypt_kdbm_scan_v1`：扫描 `BCRYPT_KEY_DATA_BLOB`/`KDBM` 结构。
- `go_tls_conn_scan_v1`：按 Go `tls.Conn` 结构参数扫描 traffic secret。
- `lsass_5lss_scan_v1`：按参数扫描 lsass 中的 Schannel `5lss` 结构。

引擎不按载荷版本选择；不同版本的结构参数由中心计划提供。当前实现复用 `agent/key_parser/pipeline.py` 中已存在的只读引擎核心，没有重新实现内存扫描算法。

## 输出

`scan-plan-result/1`：

- 顶层：`status`、`error`、`bundle_id`、各 plan 结果、警告和限制。
- 每个 plan：`plan_id`、目标身份、每个 extractor 的状态、候选密钥记录。
- 密钥记录包含地址、长度、`key_hex`、`key_base64`、结构分布信息。
- 主机只返回候选，不判断版本，不做 TLS/应用层流量验证，不进行会话绑定。

## 运行

```powershell
tools\python\python.exe agent\main_scan_plan.py `
  --plan center\examples\havoc.bundle.json
```

可选 `--pid` 指定目标 PID，`--out` 写出 JSON 报告。主机必须能够只读打开目标进程；AsyncRAT 风格的 `lsass` 目标需要管理员或 SYSTEM，且 LSA Protection 允许读取。

## 当前边界

- 目标必须已经运行；计划中的 `allowed_module_sha256` 不匹配时会拒绝扫描。
- 只读目标进程内存，不启动样本、不使用 Frida/Hook/注入、不修改目标。
- 固定样本计划不会自动扩展到其他版本；新版本必须有中心审查过的新计划。
- 本分支没有把该执行器接入现有 DSH 页面或 `key_parser_test` 上传接口。
- 本分支单元测试验证计划结构、目标角色校验、注入引擎和结果汇总；2027-01-01 已对真实运行、连接 VM 服务端的 AsyncRAT 0.5.3 宿主机载荷执行 `plan-asyncrat-0.5.3` 并返回 1 个 TLS 1.0 主密钥候选。0.5.4H–0.5.7B 和 0.5.8 本轮尚未逐一执行。
