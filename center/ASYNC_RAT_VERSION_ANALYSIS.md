# AsyncRAT 0.5.3–0.5.8 版本静态对比与取钥规则

## 范围

分析对象是 `D:\myshare` 中已提取的 8 个 AsyncRAT 客户端载荷：

- `AsyncRAT-v0.5.3.exe`
- `AsyncRAT-v0.5.4H.exe`
- `AsyncRAT-v0.5.6A.exe`
- `AsyncRAT-v0.5.6B.exe`
- `AsyncRAT-v0.5.6D.exe`
- `AsyncRAT-v0.5.7A.exe`
- `AsyncRAT-v0.5.7B.exe`
- `AsyncClient.exe`（现有 0.5.8 固定样本）

本轮只做静态文件分析、配置解密和规则一致性校验；没有运行样本、读取 lsass、使用 Hook 或注入。结论中的“验证”分为静态验证和动态取钥验证，后者当前未完成，原因见文末。

## 一、版本差异总表

| 版本 | 样本大小 | 程序集名 | TypeDef 数 | MethodDef 数 | 配置字段数 | Group 字段 | 配置端口 |
|---|---:|---|---:|---:|---:|---|---|
| 0.5.3 | 122,368 | `Stub` | 125 | 652 | 10 | 无 | `23010,23011,23012` |
| 0.5.4H | 47,616 | `Stub` | 29 | 164 | 10 | 无 | `23020,23021,23022` |
| 0.5.6A | 47,104 | `Stub` | 29 | 161 | 10 | 无 | `23030,23031,23032` |
| 0.5.6B | 47,104 | `Stub` | 29 | 161 | 10 | 无 | `23040,23041,23042` |
| 0.5.6D | 48,128 | `AsyncRAT-v0.5.6D` | 30 | 161 | 11 | 有 | `23050,23051,23052` |
| 0.5.7A | 48,128 | `AsyncRAT-v0.5.7A` | 30 | 161 | 11 | 有 | `23060,23061,23062` |
| 0.5.7B | 46,080 | `AsyncRAT-v0.5.7B` | 30 | 163 | 11 | 有 | `23070,23071,23072` |
| 0.5.8 | 46,080 | `AsyncClient` | 30 | 163 | 11 | 有 | `6606,7707,8808` |

所有样本：

- PE Machine 为 `0x14c`，即 **x86**；
- 程序集版本和文件版本均显示 `1.0.0.0`，不能作为版本区分依据；
- 应用版本来自加密配置中的 `Version` 字段；
- `.NET` 元数据 runtime 字段为 2.5，常用程序集引用为 `mscorlib/System 4.0.0.0`；
- 配置字段均使用同一套 `Aes256` 配置加密格式，能够用同一算法解密。

## 二、主要静态差异

### 1. 0.5.3 的客户端模块明显不同

0.5.3 的 TypeDef 为 125 个，约 122 KB；其他版本为 29–30 个 TypeDef，约 46–48 KB。

0.5.3 额外包含：

- 视频、摄像头、远程桌面相关接口和类型；
- `HandleRemoteDesktop`、`HandleThumbnails`、`HandleWebcam`、`HandleLimeLogger` 等处理类型；
- 多个插件相关类型。

因此 0.5.3 与后续版本的客户端代码结构差异最大，不能把后续版本的文件大小、类型数或单方法结构当作通用常量。

### 2. 0.5.4H 和 0.5.6A 保留 `CheckMiner`

0.5.4H 与 0.5.6A 的 TypeDef 均为 29 个，都包含 `CheckMiner`，都不含 `NativeMethods`。

0.5.6B 同样为 29 个 TypeDef，但：

- 不含 `CheckMiner`；
- 包含 `NativeMethods`。

因此 0.5.4H、0.5.6A、0.5.6B 在“客户端类型数”上很接近，但仍可通过 `CheckMiner`/`NativeMethods` 和加密配置版本字段区分。

### 3. 0.5.6D 起增加 `Group` 配置字段

0.5.3–0.5.6B 解密后得到 10 个配置字段；0.5.6D–0.5.8 得到 11 个字段，新增的字段中可观察到 `Default`（Group）值。

前四个版本的解密字段中没有 `Group`，从 0.5.6D 开始出现。

### 4. 0.5.7B 与 0.5.8 的结构更接近

0.5.7B 和 0.5.8 都是：

- 30 个 TypeDef；
- 163 个 MethodDef；
- 11 个解密配置字段；
- 程序集名分别为 `AsyncRAT-v0.5.7B` 和 `AsyncClient`。

它们的应用版本不同，目标哈希也不同；不能仅凭类型数量或样本大小直接区分。

## 三、版本、端口与哈希

| 版本 | 样本 SHA-256 | 配置 Hosts | 发布标签 |
|---|---|---|---|
| 0.5.3 | `1926ac99596d73ffeed3a1b6f5fa477e9e2682c42b6a5a075772a28bec9245fe` | `127.0.0.1,192.168.18.1` | `v0.5.3` |
| 0.5.4H | `7b005e77c4d57e2577f85f5646675d6d8da19c1a30b20507e994cdbe76d8e357` | `127.0.0.1,192.168.18.1` | `v0.5.4H` |
| 0.5.6A | `79488251a82fba8b42084e1ecb043c3ea4dabdf1114fe8566c713502a8d58597` | `127.0.0.1,192.168.18.1` | `v0.5.6A` |
| 0.5.6B | `8aa82e9bcf76e4ac7860f4752b661d3e0026580b226c8162c162905c77508466` | `127.0.0.1,192.168.18.1` | `0.5.6B` |
| 0.5.6D | `b199b686398c7d67135057b0feb41c6e1ee05e33293bbf67c02764ec0cd79311` | `127.0.0.1,192.168.18.1` | `v0.5.6D` |
| 0.5.7A | `26282138e39f9dab6d3bc794c0ac1ee9e0c0d08d215ef2d1306624ce15e1ed74` | `127.0.0.1,192.168.18.1` | `0.5.7A` |
| 0.5.7B | `9acf6e7b8f6fee5f7acd14023bcc5749c4bebeacc53b9a4982ba9192f99e8f8f` | `127.0.0.1,192.168.18.1` | `v0.5.7B` |
| 0.5.8 | `d5432d4d57574d70b9efd7d59f0a8de7b81b22e3e3e05fbddf43a7952745909f` | `127.0.0.1,192.168.18.130` | `v0.5.8` |

0.5.3–0.5.7B 的端口与上一轮设计的版本端口段一致；0.5.8 沿用现有固定样本的 `6606,7707,8808`。

## 四、共同取钥路径

这 8 个版本共同点比差异更重要：

1. `Settings.cs` 使用 AES-256-CBC 加密配置字段；
2. 配置字段加密使用固定 Salt、PBKDF2-HMAC-SHA1 50,000 次派生；
3. 加密格式为 `HMAC-SHA256(32) | IV(16) | AES-256-CBC 密文`；
4. 对应的 0.5.3–0.5.8 源码标签中，`ClientSocket.cs` 都调用：

   ```csharp
   SslClient.AuthenticateAsClient(..., SslProtocols.Tls, false);
   ```

   即请求 TLS 1.0；
5. 客户端通过 Windows `.NET SslStream` 使用 Schannel，TLS 1.0 主密钥位于同机 `lsass.exe` 的密钥隔离结构中；
6. 0.5.8 已验证的 `lsass_5lss_scan_v1` 引擎参数为：
   - magic：`5lss`
   - structure_size：80
   - version_offset：8
   - allowed_versions：`[0x0301]`
   - master_secret_offset：28（0x1c）
   - master_secret_length：48

因此，这几个版本的取钥规则可以共用同一个引擎和 `5lss` 参数；版本差异体现在 payload 目标身份和中心版本的映射，不在主密钥扫描参数上。

## 五、对应的规则与计划

版本画像位于 `center/version_catalog.json`：

- `asyncrat-0.5.3`
- `asyncrat-0.5.4H`
- `asyncrat-0.5.6A`
- `asyncrat-0.5.6B`
- `asyncrat-0.5.6D`
- `asyncrat-0.5.7A`
- `asyncrat-0.5.7B`
- `asyncrat-0.5.8`

每个画像包含：

- 样本精确 SHA-256；
- x86 架构；
- `config_version` 识别条件；
- 对应的 `plan_ids`。

扫描计划位于 `center/plan_catalog.json`：

| 版本 | 计划 |
|---|---|
| 0.5.3 | `plan-asyncrat-0.5.3` |
| 0.5.4H | `plan-asyncrat-0.5.4H` |
| 0.5.6A | `plan-asyncrat-0.5.6A` |
| 0.5.6B | `plan-asyncrat-0.5.6B` |
| 0.5.6D | `plan-asyncrat-0.5.6D` |
| 0.5.7A | `plan-asyncrat-0.5.7A` |
| 0.5.7B | `plan-asyncrat-0.5.7B` |
| 0.5.8 | `plan-asyncrat-fixture-current` |

每个计划都包含：

- payload 目标：实际样本文件名、SHA-256、x86 架构；
- lsass 目标：`lsass.exe`、x64 架构；
- 一个 `lsass_5lss_scan_v1` 提取器。

## 六、验证结果

### 已完成

- 8 个样本的配置字段均成功解密；
- 8 个样本的 `config_version` 与版本画像一致；
- 8 个版本的精确 SHA-256、x86 架构、计划目标哈希一致；
- 8 个画像都能选中包含 `lsass_5lss_scan_v1` 的计划；
- 计划的 `allowed_versions` 包含 TLS 1.0，主密钥偏移为 `0x1c`，长度为 48；
- 8 个样本均命中现有 `AsyncRAT_Client_DotNet` YARA 规则；
- 中心测试 9 个通过；
- 主机计划校验测试 7 个通过。

### 尚未完成

当前执行环境不是管理员，且 `RunAsPPL=2`，`OpenProcess(lsass)` 返回权限拒绝。因此本轮没有重新执行：

- 启动各版本载荷；
- 捕获各版本 TLS 1.0 会话；
- 管理员只读扫描 lsass；
- 用 Finished 记录验证 0.5.3–0.5.7B 的 `5lss` 主密钥候选。

0.5.8 固定样本的既有管理员验证记录保留在原规则模块中。新版本的动态取钥验证需要在管理员会话、LSA Protection 临时关闭且具备对应 C2 服务器证书/私钥的隔离环境中进行。
