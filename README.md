# 渗透载荷逆向分析模块

本仓库整理了两个模块的代码、规则数据、页面插件和验证记录，供组长审阅并合并到 DSH 项目：

1. **宿主机 TLS 会话密钥定位**
2. **渗透载荷逆向解析规则**

当前内容以 Windows x64 载荷分析为主。仓库不包含真实样本、原始密钥材料、抓包文件和运行产生的证据。

## 模块一：宿主机 TLS 会话密钥定位

代码位置：

- `agent/host_tls/`
- `agent/main_host_tls.py`
- `plugins/tls_key/`

当前实现：

- 通过 Frida 在 Win11 宿主机启动样本，Havoc/Windows 样本走 Schannel/BCrypt Hook，Sliver/Go 样本走 Go `crypto/tls` Hook。
- 记录 TLS 会话密钥（traffic secret）在进程内的地址和角色，并保存验证所需的 TLS 记录证据。
- DSH 页面入口为侧边栏「TLS 密钥定位」。

状态说明：这个模块目前仍是 Frida 动态验证原型，用于定位、采集和验证密钥材料，不是“主机组件按静态规则只读内存取钥”的最终实现。静态取钥规则在模块二中。

详见：

- [模块 README](agent/host_tls/README.md)
- [模块验证记录](agent/host_tls/VERIFICATION.md)
- [模块讲解](agent/host_tls/模块讲解.md)

## 模块二：渗透载荷逆向解析规则

代码位置：

- `agent/payload_rules/`
- `plugins/payload_rules/`

当前实现：

- 规则页面入口为 DSH 侧边栏「载荷逆向规则」，只读展示识别、网络特征、加密流程、提取规则和解密方法。
- 固定样本静态规则：
  - Havoc：应用层 AES Key/IV（Instance 指针链）和 TLS 1.3 KDBM 内存扫描规则，均已完成现场验证。
  - Sliver：Go 1.27.3 `crypto/tls.Conn` 结构扫描规则，已完成现场验证。
  - AsyncRAT：0.5.8 x86 `.NET` 客户端的 TLS 1.0 主密钥规则，在宿主机 `lsass.exe` 中按 Schannel `5lss` 结构扫描，已完成管理员只读验证。
- YARA：
  - `havoc_demon_defensive.yar`
  - `sliver_implant_go.yar`
  - `asyncrat_client_dotnet.yar`

状态说明：Havoc、Sliver 和 AsyncRAT 的固定样本取钥规则均已完成验证。AsyncRAT 的主密钥不在载荷进程内，而在同机 lsass.exe；其规则需要管理员/SYSTEM，宿主机验证时还需要临时关闭 LSA Protection 并重启。AsyncRAT 的应用层命令/消息解析尚未实现。

详见：

- [模块 README](agent/payload_rules/README.md)
- [模块验证记录](agent/payload_rules/VERIFICATION.md)
- [模块讲解](agent/payload_rules/模块讲解.md)

## 目录

```text
agent/
  host_tls/                 TLS 密钥定位实现、Hook 和文档
  main_host_tls.py          TLS 密钥定位命令行入口
  payload_rules/            规则数据、静态规则、YARA、验证脚本和文档
  config.py                 配置（包含 HOST_TLS 相关参数）
  requirements.txt          Python 依赖
plugins/
  tls_key/                  「TLS 密钥定位」DSH 页面插件
  payload_rules/            「载荷逆向规则」DSH 页面插件
  analysis/cordis.patch.yml DSH 插件注册配置
```

## 合并到主项目

项目基线为 DSH 固定版本 `dsh-v0.2.0-rc.2`，页面依赖项目现有的 Node/Python 运行环境。

建议按以下步骤合并：

1. 把 `agent/host_tls/`、`agent/main_host_tls.py`、`agent/payload_rules/` 合并到主项目对应目录。
2. 把 `plugins/tls_key/`、`plugins/payload_rules/` 合并到主项目 `plugins/` 目录。
3. 合并 `agent/config.py` 中的 `HOST_TLS_*` 配置项；如果主项目已有其他配置修改，不要直接覆盖整个文件。
4. 合并 `agent/requirements.txt` 中的 `frida==17.32.1` 依赖；同样不要覆盖主项目已有依赖。
5. 在 `plugins/analysis/cordis.patch.yml` 的 insert 列表中增加下面两个入口；仓库中已附带当前项目的参考文件：

```yaml
- id: tls-key-hunter
  name: '../tls_key/host.ts'
- id: payload-rules
  name: '../payload_rules/host.ts'
```

6. 重启项目 DSH，侧边栏应出现「TLS 密钥定位」和「载荷逆向规则」。

模块代码不修改 DSH 核心；页面插件由 DSH 加载，重新加载客户端插件前不要只刷新页面。

## 运行与权限

- 模块页面依赖主项目的 DSH 运行环境。
- TLS 密钥定位需要安装 `frida`，并能启动目标 PE；输出目录会写入 `agent/data/host_tls/`。
- `agent/payload_rules/verify_havoc_static.py` 需要读取目标进程内存的权限，只做只读验证，不进行注入、Hook 或修改目标。
- `agent/payload_rules/verify_asyncrat_static.py` 需要管理员/SYSTEM 权限读取同机 `lsass.exe`，并需要 Npcap 被动抓包；宿主机启用 `RunAsPPL=2` 时需在隔离测试环境临时关闭 LSA Protection 并重启后验证，完成后恢复。
- 静态规则的地址、偏移和适用版本见各规则 JSON 中的 `fixed_build`、`identification` 和 `extractors`。

## 当前边界

- 宿主机 TLS 密钥定位仍是动态原型，不能作为最终主机组件取钥方案。
- Havoc、Sliver、AsyncRAT 的静态取钥规则只对各自的固定样本版本有效；其他构建需要重新静态分析。
- Sliver 静态规则只取得当前 `tls.Conn` 保留的应用流量 secret，不包含不再留存的握手 traffic secret。
- AsyncRAT 静态规则依赖同机 lsass.exe 的 5lss 结构和可读权限；LSA Protection 会阻止访问，生产主机组件需要单独处理这一前置条件。AsyncRAT 应用层命令/消息解析、网络特征细化尚未实现。
- Havoc 后续命令/返回解析、Sliver 应用层消息解析、网络特征筛选仍未完成。
- 仓库中的规则和文档包含实验室环境下的样本哈希和测试地址；对外公开前请确认单位、导师和项目的脱敏要求。

## 不提交的内容

以下内容应在运行环境中保留，不要提交到仓库：

- 真实样本、测试上传文件
- `evidence.json`、`frida_messages.jsonl`、pcap、lsass 转储和密钥候选
- `agent/data/` 下的运行产物
- token、账号、日志、VM 凭据和本机绝对路径
- `node_modules`、工具目录、DSH 上游源码和虚拟机镜像
