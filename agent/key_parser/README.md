# 密钥解析测试模块

位置：`agent/key_parser`；入口：`agent/main_key_parser.py`。

用途：读取现有的 `havoc_static_rules.json`、`sliver_static_rules.json`、`asyncrat_static_rules.json`，在只读前提下查找固定样本进程或同机 lsass 中的密钥材料和位置，生成 JSON 报告。该模块是页面测试版，不是最终主机组件。

## 输入输出

- 输入：规则包路径；可选目标 PID。
- 输出：JSON 报告，包含规则摘要、已校验载荷进程、扫描目标、密钥记录、警告和限制。
- 页面入口：「密钥解析测试」。
- 页面接口：`/api/keyParserTest/rule`、`/api/keyParserTest/scan`。

## 支持的解析引擎

- Havoc：`module_pointer_chain`（Instance 指针链读取 AES Key/IV）、`process_memory_scan`（`BCRYPT_KEY_DATA_BLOB`/`KDBM` 扫描）。
- Sliver：`process_memory_structure_scan`（Go `tls.Conn` 的 in/out trafficSecret 切片扫描）。
- AsyncRAT：`lsass_memory_structure_scan`（lsass 内 `5lss` 结构扫描；先校验 AsyncRAT 固定样本进程）。

## 运行条件

- 先启动规则对应的固定样本，并建立目标会话。
- 读取 Havoc/Sliver 目标进程需要能够只读打开该进程。
- 读取 AsyncRAT 的 lsass.exe 需要管理员或 SYSTEM 权限；LSA Protection 开启时会返回错误。
- 解析只使用只读内存访问，不启动样本、不注入、不 Hook、不修改目标。

## 结果文件与限制

当前测试版只返回页面报告，不保存密钥材料或内存转储；不进行 TLS/应用层流量解密。密钥候选尚未与流量交叉验证，需由中心或后续流量分析验证。
