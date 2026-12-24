"""集中参数：业务通过 import config 读取它们，路径由本文件的位置确定。"""

from pathlib import Path
import os


def _installed_vmrun():
    """VMware 是系统前置条件，从安装登记读取位置，不绑定开发机盘符。"""
    import os
    import winreg
    for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\VMware, Inc.\VMware Workstation", 0, winreg.KEY_READ | view) as key:
                directory, _ = winreg.QueryValueEx(key, "InstallPath")
            return Path(directory) / "vmrun.exe"
        except OSError:
            continue
    return Path(os.environ.get("ProgramFiles(x86)", "C:/Program Files (x86)")) / "VMware/VMware Workstation/vmrun.exe"

# 从当前文件推导工程目录，因此从 VS Code 或其他工作目录启动都能定位数据库和规则。
AGENT_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = AGENT_ROOT.parent
DATA_DIR = AGENT_ROOT / "data"

DATABASE_PATH = DATA_DIR / "tasks.sqlite3"  # 当前批次工作库；整批归档成功后清空并压缩，结果文件保留。
MAX_SAMPLE_SIZE = 256 * 1024 * 1024         # 单个样本的大小上限：256 MiB。
MAX_CART_SIZE = MAX_SAMPLE_SIZE + 1024 * 1024
MAX_ARCHIVE_SIZE = 4 * 1024 * 1024 * 1024
SAMPLE_IMPORT_TIMEOUT_SECONDS = 60
RESTRICTED_WORK_ROOT = DATA_DIR / 'restricted'
STATIC_SESSION_MESSAGE_LIMIT = 16 * 1024 * 1024
STATIC_SESSION_POLL_SECONDS = 0.02
STATIC_WORKSPACE_MAX_SIZE = 4 * 1024 * 1024 * 1024

# 下面只配置扫描需要的规则和运行参数；样本登记不读取这些参数。
YARA_RULES_DIR = AGENT_ROOT / "static_analysis/resources/yara"
# 初始线索排序复用模块内固定脚本，不依赖研究目录或加载外部 Skill。
SIGNAL_RANKING_SCRIPT = AGENT_ROOT / "static_analysis/resources/signals/rank_signals.py"
# analyze_static 使用这里的规则；自定义本次规则时直接调用 scan_yara。
# 键是规则的命名空间，值是文件路径；同名规则可以由不同命名空间区分。
YARA_RULES = {
    "antidebug_antivm": str(YARA_RULES_DIR / "antidebug_antivm.yar"),
    "capabilities": str(YARA_RULES_DIR / "capabilities.yar"),
    "crypto_signatures": str(YARA_RULES_DIR / "crypto_signatures.yar"),
    "packer_compiler_signatures": str(YARA_RULES_DIR / "packer_compiler_signatures.yar"),
}

# scan_capa 读取这两个路径，分别提供能力规则和识别库函数的签名。
# 修改后影响下一次 capa 扫描；规则、签名与上游许可证集中在静态分析模块内。
CAPA_RULES_DIR = AGENT_ROOT / "static_analysis/resources/capa/rules"
CAPA_SIGNATURES_DIR = AGENT_ROOT / "static_analysis/resources/capa/sigs"
CAPA_DEFAULT_BACKEND = 'auto'  # 原生 PE 使用既有 Ghidra；托管 PE 使用 dotnet，可显式选 vivisect。
CAPA_STRING_PREFILTER_MIN_FEATURES = 10000  # 大特征集先排除不可能命中的字面字符串，完整匹配仍交给 capa。

# PyGhidra 从项目内安装目录加载引擎；JDK 仅在工具子进程中使用。
GHIDRA_INSTALL_DIR = PROJECT_ROOT / "ghidra_12.2_PUBLIC"
GHIDRA_JAVA_HOME = PROJECT_ROOT / "tools/java25/jdk-25.0.5+8"
# 多个任务只共用工具读取能力；任务目录仍由各自的 AppContainer SID 隔离。
STATIC_TOOL_CAPABILITY_NAME = "AutoReverseTrojan.StaticTools.Read"
GHIDRA_DECOMPILE_TIMEOUT_SECONDS = 30
GHIDRA_PCODE_DEFINITION_DEPTH = 3
GHIDRA_INSTRUCTION_LIMIT = 30
GHIDRA_INSTRUCTION_MAX = 100
GHIDRA_BYTE_LIMIT = 64
GHIDRA_BYTE_MAX = 1024
GHIDRA_CONTEXT_LIMIT = 30
GHIDRA_CONTEXT_MAX = 100

# 托管元数据与IL按方法或指令分页，保持与原生读取接口相同的规模。
MANAGED_READ_LIMIT = 30
MANAGED_READ_MAX = 100

# analyze_all_static 用这里的清单验证全部工具；普通分析由调用者明确选择工具。
STATIC_TOOLS = ["static_info", "yara", "capa", "ghidra"]
STATIC_TIMEOUT_SECONDS = 300  # 工具进程等待时限，单位为秒；超过时限结束进程。
CASE_GHIDRA_TIMEOUT_SECONDS = 600  # 正式案例的首次 Ghidra 自动分析预算。
BRIDGE_CLEANUP_RESERVE_SECONDS = 60  # 桥接等待工具超时后的进程清理与结果保存，不延长工具配额。

# 相对于 Task 工作目录的分类；同一次运行的原始结果、业务结果和日志一起保存。
ARTIFACT_DIRECTORIES = {
    "static_info": "tool-logs/static_info", "yara": "tool-logs/yara",
    "capa": "tool-logs/capa", "ghidra": "tool-logs/ghidra",
    "decompile": "decompilation", "instructions": "disassembly",
    "bytes": "memory", "query": "xrefs", "function_context": "xrefs",
    "confirmation": "capability_mapping", "summary": "static_summaries",
}

# DSH 取证与能力确认的运行边界，模型自行选择工具和参数。
BATCH_OUTPUT_ROOT = DATA_DIR
AGENT_MAX_ANALYSIS_CALLS = 160
CASE_BYTE_READ_MAX = 4096
CASE_TEXT_READ_MAX = 200
AGENT_MAX_DECOMPILED_FUNCTIONS = 80
AGENT_REVIEW_FOLLOWUP_ROUNDS = 2
AGENT_JSON_CORRECTION_ATTEMPTS = 3
STATIC_STRING_MIN_LENGTH = 4
AGENT_READ_PAGE_SIZE = 30
AGENT_CONTEXT_ITEM_CHARACTERS = 1500
AGENT_CONTEXT_CHARACTERS = 12000

# 只报告当前解释器可发现的静态解析库，不自动安装依赖。
STATIC_SCRIPT_PACKAGES = {
    'pefile': 'pefile', 'dnfile': 'dnfile', 'dncil': 'dncil',
    'cryptography': 'cryptography', 'Crypto': 'pycryptodome', 'capstone': 'capstone',
}

# 能力确认使用固定本地知识，不在分析时下载或更新。
ATTACK_DATA_PATH = AGENT_ROOT / "capability_mapping/resources/attack/enterprise-attack-19.2.json"
ATTACK_SOURCE_PATH = ATTACK_DATA_PATH.parent / "source.json"
ATTACK_CHINESE_PATH = ATTACK_DATA_PATH.parent / "introductions_zh.json"
CAPABILITY_CONFIRMATION_RULE_VERSION = "1.0"

# 报告固定本任务的已有判断；不新建模型循环或报告数据库。
REPORT_DIRECTORY = "reports"
REPORT_NOTES_FILENAME = "reporting_notes.json"
CASE_DIRECTORY = "case"  # 分阶段案例文件；保留已有任务目录与工具原始产物布局。

# Windows 采集命令；便携工具放项目 tools，不修改系统 PATH。
RABIN2_PATH = PROJECT_ROOT / 'tools/radare2/bin/rabin2.exe'
RADARE2_PATH = PROJECT_ROOT / 'tools/radare2/bin/radare2.exe'
DIEC_PATH = PROJECT_ROOT / 'tools/die/diec.exe'
SSDEEP_PATH = PROJECT_ROOT / 'tools/ssdeep/ssdeep.exe'
FILE_PATH = PROJECT_ROOT / 'tools/msys/usr/bin/file.exe'
STRINGS_PATH = PROJECT_ROOT / 'tools/binutils/strings.exe'
OBJDUMP_PATH = PROJECT_ROOT / 'tools/binutils/objdump.exe'
STATIC_NATIVE_FILE_PATH = PROJECT_ROOT / 'tools/file/mingw64/bin/file.exe'
STATIC_NATIVE_MAGIC_PATH = PROJECT_ROOT / 'tools/file/mingw64/share/misc/magic.mgc'
STATIC_FUZZY_LIBRARY_PATH = PROJECT_ROOT / 'tools/ssdeep/fuzzy_64.dll'
STATIC_NATIVE_PREVIEW_BYTES = 4096
STATIC_NATIVE_READ_ROOTS = (STATIC_NATIVE_FILE_PATH.parent.parent, RADARE2_PATH.parent.parent,
    DIEC_PATH.parent, SSDEEP_PATH.parent, OBJDUMP_PATH.parent)
STATIC_NATIVE_COMMANDS = {
    'file': [str(STATIC_NATIVE_FILE_PATH), '-b', '-m', str(STATIC_NATIVE_MAGIC_PATH), '{sample}'],
    'die': [str(DIEC_PATH), '{sample}'],
    'rabin2_info': [str(RABIN2_PATH), '-I', '{sample}'],
    'rabin2_zz': [str(RABIN2_PATH), '-zz', '{sample}'],
    'rabin2_imports': [str(RABIN2_PATH), '-i', '{sample}'],
    'strings': [str(STRINGS_PATH), '-a', '-n', str(STATIC_STRING_MIN_LENGTH), '{sample}'],
    'objdump_p': [str(OBJDUMP_PATH), '-p', '{sample}'],
    'r2_crypto': [str(RADARE2_PATH), '-q', '-c', '/ca aes; /ca sm4', '{sample}'],
}

# 动态分析只连接明确配置的专用 VMware 环境，凭据保存在虚拟机目录。
DYNAMIC_VMRUN_PATH = _installed_vmrun()
DYNAMIC_VM_PATH = PROJECT_ROOT / 'vm/Win10-dynamic/Win10-dynamic.vmx'
DYNAMIC_CREDENTIALS_PATH = DYNAMIC_VM_PATH.parent / 'guest-credentials.local.json'
DYNAMIC_RUNTIME_PATH = DYNAMIC_VM_PATH.parent / 'dynamic-runtime.local.json'
DYNAMIC_TOOLS_DIRECTORY = PROJECT_ROOT / 'tools/dynamic'
DYNAMIC_GUEST_DIRECTORY = r'C:\Analysis'
DYNAMIC_SNAPSHOT = 'dynamic-clean'
DYNAMIC_OBSERVATION_SECONDS = 60
DYNAMIC_MAX_RUNS = 2
DYNAMIC_TIMEOUT_SECONDS = 360
DYNAMIC_BOOT_TIMEOUT_SECONDS = 120
DYNAMIC_TOOLS = ['procmon', 'fakenet', 'pktmon']
DYNAMIC_CONTROLLED_NETWORK_ENABLED = True
DYNAMIC_NETWORK_EXTENSION = os.environ.get('TROJAN_DYNAMIC_NETWORK_EXTENSION')
DYNAMIC_NAT_CONFIG_PATH = Path(os.environ['PROGRAMDATA']) / 'VMware/vmnetnat.conf'
DYNAMIC_REAL_DNS = ['1.1.1.1']
DYNAMIC_NAT_GUEST_OFFSET = 10
DYNAMIC_NON_PUBLIC_IPV4_NETWORKS = (
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
    '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24',
    '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15',
    '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
)
DYNAMIC_PUBLIC_IPV4_EXCEPTIONS = ('192.0.0.9/32', '192.0.0.10/32')
DYNAMIC_GUEST_IP = '192.0.2.10'
DYNAMIC_GUEST_GATEWAY = '192.0.2.1'
DYNAMIC_SAMPLE_USER = 'analyst'

# 宿主机 TLS 会话密钥定位：Frida 启动样本并记录 Schannel/BCrypt 密钥导入地址。
HOST_TLS_OUTPUT_ROOT = DATA_DIR / "host_tls"
HOST_TLS_OBSERVATION_SECONDS = 30
HOST_TLS_TIMEOUT_SECONDS = 60
HOST_TLS_FRIDA_SCRIPT = AGENT_ROOT / "host_tls" / "hook.js"
HOST_TLS_MAX_RECORDS = 64
# Go TLS（Sliver 等未混淆 Go 载荷）使用独立 Hook；符号地址由项目自带 rabin2 解析。
HOST_TLS_GO_FRIDA_SCRIPT = AGENT_ROOT / "host_tls" / "go_hook.js"
HOST_TLS_GO_MAX_RECORDS = 128
HOST_TLS_GO_MAX_SEQUENCE = 256
HOST_TLS_SYMBOL_TIMEOUT_SECONDS = 120
