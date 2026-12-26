# 验证记录

## 2026-12-26：规则驱动密钥解析测试页面

新增 `agent/key_parser/`、入口 `agent/main_key_parser.py` 和页面插件 `plugins/key_parser_test/`。测试版读取现有三份 `static_rules.json`，在只读条件下解析 Havoc、Sliver、AsyncRAT 的密钥材料与位置，并在页面显示报告。

已完成的定向检查：

- Python 语法检查：`main_key_parser.py`、`key_parser/pipeline.py`、`key_parser/memory.py`、`key_parser/models.py` 通过。
- 页面客户端 `client.js` 通过 `node --check`；宿主端 `host.ts` 通过 `tsx` 语法检查。
- 宿主接口用临时测试入口验证：规则包上传、查询、删除均返回预期结果；无目标进程时查询返回“未找到目标进程”的结构化报告。
- Havoc 固定样本应用层规则：用子进程方式启动 `demon1.x64.exe`，只读解析成功取得 2 条记录（AES Key 与 IV），元数据 Key/IV/AgentID 校验均为 True；未启动 C2 时 TLS `KDBM` 扫描无候选，报告保留该警告。
- 合成结构测试：`KDBM` 扫描能正确解析算法名和 32 字节 Key；Sliver `tls.Conn` 扫描能识别 in/out 两个切片并正确映射方向；AsyncRAT 报告路径能从合成 `5lss` 结构中取到偏移 0x1C 的 48 字节主密钥。合成测试使用临时测试脚本，不作为真实样本验证。
- 规则入口边界：现有三份 `fixed_build` 的 SHA-256 与样本文件一致；无目标进程时不会启动样本。
- 页面代码审查修复：修正 `KeyCard` 误用 React 保留属性 `key` 的问题；表单回车改为按当前状态执行查询或上传；增加载荷 PID 说明、上传文件 1 MiB 限制、删除规则包、非 JSON/401/404 错误提示、权限错误说明、角色和状态中文显示、长文本换行和可访问性状态；样式注入移入 `ctx.effect` 生命周期。上述变更待重启页面后实测。

当前限制：

- 新页面需要重启项目 DSH 后才会加载；当前没有执行重启，页面实际渲染、侧栏入口和浏览器交互尚未验证。
- 当前 C2 服务端未运行，Havoc TLS `KDBM`、Sliver 和 AsyncRAT 的真实会话验证尚未完成；AsyncRAT 页面读取还需要页面后端以管理员或 SYSTEM 运行并允许读取 lsass。
- DSH 工具进程在当前环境中受进程访问限制，不能读取外部目标进程；页面宿主端启动的 Python 目标可见性和进程权限需要在重启后实际验证。
- 测试版没有接入流量解密；报告只包含内存解析出的密钥、位置、结构和警告，不包含 TLS/应用层明文。
