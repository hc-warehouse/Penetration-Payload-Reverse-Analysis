"""密钥解析测试的数据对象。"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass, field


@dataclass
class ProcessIdentity:
    """已通过规则固定样本 SHA-256 校验的进程。"""

    pid: int
    name: str
    image: str
    sha256: str

    def to_dict(self):
        return asdict(self)


@dataclass
class KeyRecord:
    """一条从只读内存中解析出的密钥材料记录。"""

    extractor_id: str
    engine: str
    material: str
    role: str
    address: int
    length: int
    value: bytes
    object_address: int | None = None
    details: dict = field(default_factory=dict)

    def to_dict(self):
        record = {
            'extractor_id': self.extractor_id,
            'engine': self.engine,
            'material': self.material,
            'role': self.role,
            'address': hex(self.address) if self.address else None,
            'object_address': hex(self.object_address) if self.object_address else None,
            'length': self.length,
            'key_hex': self.value.hex(),
            'key_base64': base64.b64encode(self.value).decode('ascii'),
            'details': self.details,
        }
        return record
