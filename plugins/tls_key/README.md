# TLS 密钥定位页面插件

位置：`plugins/tls_key`。DSH Web 侧边栏新增「TLS 密钥定位」入口，不改“项目分析”页面、Skill 与 VM 流程。

- `host.ts`：注册 `/api/tlsKeyHunter/upload`（流式上传 `.exe`）、`/api/tlsKeyHunter/run`（调用 `agent/main_host_tls.py`）、`/api/tlsKeyHunter/verify`（调用 `main_host_tls.py --verify` 按地址验证解密）、`/api/tlsKeyHunter/report`（读取 `report.md` / `result.json`）。
- `client.js`：注册侧边栏面板项（id `tls-key-hunter`）与上传/报告页面；选择 `.exe`、填写观察秒数后点击「开始分析」，页面自动识别 Havoc（Schannel/BCrypt）或 Sliver（Go crypto/tls）引擎，显示引擎、C2 地址/端口和 TLS 会话密钥地址；Sliver 密钥额外显示 label 与 client_random 缩略值。每个地址旁有「验证」按钮，点击后调用验证接口并显示通过/失败、方向与明文片段。`report.md` 仍只包含地址。
- 加载：`plugins/analysis/cordis.patch.yml` 的 `insert` 列表包含 `tls-key-hunter: ../tls_key/host.ts`；重启 DSH 生效。
- 后端模块与验证记录见 `agent/host_tls/`；Havoc 与 Sliver/Go TLS 的引擎识别、Hook 和验证限制见该目录 README 与 VERIFICATION。
