"""ScanPlan 通用引擎注册表。

引擎只按结构参数执行只读扫描，不按载荷版本分支；实现复用现有的只读
解析核心。lsass 5lss 引擎是同一套 Schannel 结构扫描，不依赖载荷版本。
"""

from __future__ import annotations

import sys
from pathlib import Path

AGENT_ROOT = Path(__file__).resolve().parent.parent
if str(AGENT_ROOT) not in sys.path:
    sys.path.insert(0, str(AGENT_ROOT))

from key_parser.pipeline import _scan_kdbm, _scan_module_pointer_chain, _scan_sliver
from key_parser.models import KeyRecord
from payload_rules import verify_asyncrat_static as schannel


def _scan_lsass_5lss(handle, extractor):
    """按参数扫描 lsass 中的 5lss 结构，不判断载荷版本。"""
    scan = extractor.get('scan', {})
    allowed_versions = []
    for value in scan.get('allowed_versions', []):
        allowed_versions.append(int(value))
    secret_offset = int(scan.get('master_secret_offset', 28))
    secret_length = int(scan.get('master_secret_length', 48))
    structures, versions = schannel.scan_lsass_5lss(handle)
    records = []
    for structure in structures:
        if allowed_versions:
            if int(structure['version']) not in allowed_versions:
                continue
        raw = structure.get('raw', b'')
        if secret_offset + secret_length > len(raw):
            continue
        records.append(KeyRecord(
            extractor_id=extractor.get('id', ''),
            engine='lsass_memory_structure_scan',
            material='Windows Schannel TLS 1.0 master secret',
            role='tls10_master_secret',
            address=int(structure['address']) + secret_offset,
            length=secret_length,
            value=bytes(raw[secret_offset:secret_offset + secret_length]),
            object_address=int(structure['address']),
            details={
                'structure_address': hex(int(structure['address'])),
                'structure_size': int(structure['size']),
                'structure_version': hex(int(structure['version'])),
                'observed_versions': _hex_version_counts(versions),
            },
        ))
    metadata = {'observed_versions': _hex_version_counts(versions)}
    return records, metadata


def _hex_version_counts(versions):
    """把结构版本计数转成可 JSON 序列化的十六进制键。"""
    result = {}
    for key, value in versions.items():
        result[hex(key)] = value
    return result


def make_engine_spec(extractor):
    """把 ScanPlan extractor 转换为现有引擎接受的结构提取器参数。"""
    spec = {}
    params = extractor.get('params', {})
    if not isinstance(params, dict):
        raise ValueError('extractor.params 必须是对象：' + str(extractor.get('id')))
    for key, value in params.items():
        spec[key] = value
    spec['id'] = extractor.get('id')
    spec['type'] = extractor.get('engine')
    return spec


ENGINE_HANDLERS = {
    'module_pointer_chain_v1': _scan_module_pointer_chain,
    'bcrypt_kdbm_scan_v1': _scan_kdbm,
    'go_tls_conn_scan_v1': _scan_sliver,
    'lsass_5lss_scan_v1': _scan_lsass_5lss,
}


def supported_engines():
    """返回主机组件支持的引擎名。"""
    result = []
    for name in ENGINE_HANDLERS:
        result.append(name)
    return result
