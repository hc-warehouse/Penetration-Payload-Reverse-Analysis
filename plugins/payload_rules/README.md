# 载荷逆向规则页面插件

位置：`plugins/payload_rules`。DSH Web 侧边栏新增「载荷逆向规则」入口，只读展示 `agent/payload_rules/rules.json` 中已整理的规则。

- `host.ts`：注册 `GET /api/payloadRules/list`，读取 `agent/payload_rules/rules.json` 并返回 `{ ok, value }`；读取或 JSON 解析失败返回错误信息。
- `client.js`：注册侧边栏面板项（id `payload-rules`）和页面；按工具切换 Havoc、Sliver、AsyncRAT，展示载荷识别规则、网络特征筛选方法、加密流程、解密材料提取规则、解密方法及适用条件；不执行识别、提取或解密。
- 加载：`plugins/analysis/cordis.patch.yml` 的 `insert` 列表已加入 `payload-rules: ../payload_rules/host.ts`；重启项目 DSH 生效。

规则数据和来源说明见 `agent/payload_rules/README.md`。
