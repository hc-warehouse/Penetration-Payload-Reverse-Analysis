# 密钥解析测试页面插件

位置：`plugins/key_parser_test`。提供「密钥解析测试」页面入口，用于测试规则驱动的只读内存解析流程。

- `host.ts`：注册 `POST /api/keyParserTest/rule` 上传现有 `static_rules.json` 规则包，注册 `POST /api/keyParserTest/scan` 调用测试解析入口。
- `client.js`：上传规则包（最大 1 MiB）、选择载荷进程 PID（可选）、查询密钥位置和内容、删除当前规则包；显示进程、提取器、密钥记录、警告和限制，并支持下载 JSON 报告。
- 后端入口：`agent/main_key_parser.py`；解析模块：`agent/key_parser/`。

页面只调用只读内存接口，不启动样本、不使用 Frida/Hook/注入。上传规则包后，页面会按规则固定样本 SHA-256 自动查找目标进程；AsyncRAT 规则需要管理员或 SYSTEM 权限读取 lsass，且 LSA Protection 需允许读取。
