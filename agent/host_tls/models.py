"""宿主机 TLS 会话密钥定位的数据对象。"""

from dataclasses import asdict, dataclass, field


@dataclass
class HostTlsKeyLocation:
    """Frida 捕获到的一条 TLS 会话密钥地址记录（页面不显示密钥内容，验证材料另存 evidence）。"""

    sequence: int
    api: str
    address: str
    size: int
    key_object_address: str | None = None
    key_object_size: int | None = None
    blob_type: str | None = None
    blob_address: str | None = None
    blob_size: int | None = None
    key_data_address: str | None = None
    key_data_size: int | None = None
    module: str | None = None
    module_base: str | None = None
    caller_address: str | None = None
    call_stack_modules: list[str] = field(default_factory=list)
    thread_id: int | None = None
    captured_at: str | None = None
    label: str | None = None
    client_random_hex: str | None = None
    direction: str | None = None

    def to_dict(self):
        return asdict(self)


@dataclass
class HostTlsResult:
    """一次宿主机运行的完整结果。"""

    run_id: str
    status: str
    error: str | None
    sample_path: str
    sample_name: str
    sample_sha256: str
    sample_size: int
    pid: int | None
    tls_detected: bool
    keys: list[HostTlsKeyLocation]
    targets: list[dict]
    output_directory: str
    started_at: str
    finished_at: str | None = None
    limitations: list[str] = field(default_factory=list)
    messages_file: str | None = None
    evidence_file: str | None = None
    engine: str = 'windows_schannel'
    c2_urls: list[str] = field(default_factory=list)
    c2_ports: list[int] = field(default_factory=list)

    def to_dict(self):
        value = asdict(self)
        value["keys"] = [item.to_dict() for item in self.keys]
        return value


class HostTlsError(Exception):
    """宿主机 TLS 定位流程的错误。"""
