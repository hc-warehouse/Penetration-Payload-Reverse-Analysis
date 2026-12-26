"""按现有静态规则从只读进程内存解析密钥候选。

这个模块是页面测试版使用的解析核心，不是最终主机组件。它只读取
目标进程内存，不启动样本、不使用 Frida/Hook/注入，也不修改目标。
"""

from __future__ import annotations

import json
import struct
import sys
import time
from datetime import datetime
from pathlib import Path

AGENT_ROOT = Path(__file__).resolve().parent.parent
if str(AGENT_ROOT) not in sys.path:
    sys.path.insert(0, str(AGENT_ROOT))

from payload_rules import verify_asyncrat_static as asyncrat
from payload_rules import verify_havoc_static as havoc
from key_parser import memory
from key_parser.models import ProcessIdentity, KeyRecord

SUPPORTED_TOOLS = ('havoc', 'sliver', 'asyncrat')
CHUNK_SIZE = 1024 * 1024


def _hex_address(value):
    if isinstance(value, int) and value:
        return hex(value)
    return None


def _error_text(error):
    text = str(error).strip()
    if not text:
        return type(error).__name__
    return text


def load_rule(rule_path):
    """读取并做入口校验。"""
    path = Path(rule_path)
    data = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(data, dict):
        raise ValueError('规则文件根节点必须是 JSON 对象。')
    tool = data.get('tool')
    if tool not in SUPPORTED_TOOLS:
        raise ValueError('暂不支持的规则工具：' + str(tool))
    if not isinstance(data.get('extractors'), list) or not data['extractors']:
        raise ValueError('规则文件缺少 extractors。')
    fixed = data.get('fixed_build')
    if not isinstance(fixed, dict) or not fixed.get('sha256') or not fixed.get('file_name'):
        raise ValueError('规则文件缺少 fixed_build.file_name 或 fixed_build.sha256。')
    return data


def rule_summary(rule):
    extractors = []
    for extractor in rule.get('extractors', []):
        extractors.append({
            'id': extractor.get('id'),
            'type': extractor.get('type'),
            'status': extractor.get('status'),
        })
    fixed = rule.get('fixed_build', {})
    return {
        'rule_id': rule.get('rule_id'),
        'tool': rule.get('tool'),
        'file_name': fixed.get('file_name'),
        'sha256': fixed.get('sha256'),
        'size': fixed.get('size'),
        'extractors': extractors,
        'verification': rule.get('verification'),
    }


def _base_report(rule):
    return {
        'status': 'failed',
        'error': None,
        'rule': rule_summary(rule),
        'payload': None,
        'targets': [],
        'warnings': [],
        'limitations': [
            '本测试版只做只读内存解析，不启动样本、不使用 Frida/Hook/注入，也不修改目标进程。',
            '本测试版尚未把密钥与 TLS 或应用层流量做交叉验证；密钥候选需由中心或后续流量分析验证。',
            '解析结果保存在本次页面响应中，不写入磁盘。',
        ],
        'generated_at': datetime.now().astimezone().isoformat(timespec='seconds'),
    }


def _resolve_payload_pid(rule, target_pid):
    file_name = rule['fixed_build']['file_name']
    if target_pid is not None:
        return int(target_pid)
    pid = memory.find_process(file_name)
    if pid is None:
        raise OSError('未找到目标进程 ' + file_name + '；请先启动规则对应的固定样本。')
    return pid


def _identity_from_open_result(identity):
    return ProcessIdentity(
        pid=int(identity['pid']),
        name=str(identity['name']),
        image=str(identity['image']),
        sha256=str(identity['sha256']),
    )


def _extractor_result(extractor, keys, error=None):
    result = {
        'extractor_id': extractor.get('id'),
        'type': extractor.get('type'),
        'status': 'succeeded',
        'key_count': len(keys),
        'error': None,
    }
    if error is not None:
        result['status'] = 'failed'
        result['error'] = _error_text(error)
    elif len(keys) == 0:
        result['status'] = 'empty'
    return result


def _scan_module_pointer_chain(handle, extractor):
    """执行 Havoc 的 Instance 指针链规则，读取 AES Key/IV 及地址。"""
    outputs = extractor.get('outputs', {})
    if not outputs:
        raise ValueError('module_pointer_chain 缺少 outputs。')
    module_base = havoc.main_module_base(handle)
    deadline = time.time() + 10.0
    found_state = None
    found_addresses = None
    last_error = None
    while time.time() < deadline:
        state = {'module_base': module_base}
        addresses = {}
        try:
            for step in extractor.get('steps', []):
                address_spec = step['address']
                base_name = address_spec['base']
                if base_name == 'module':
                    base_address = module_base
                else:
                    if base_name not in state:
                        raise KeyError('missing pointer: ' + base_name)
                    base_address = state[base_name]
                    if not memory.is_user_pointer(base_address):
                        raise ValueError('pointer not ready: ' + base_name)
                address = base_address + int(address_spec.get('rva', 0)) + int(address_spec.get('offset', 0))
                operation = step['op']
                if operation == 'read_u64':
                    value = int.from_bytes(havoc.read_memory(handle, address, 8), 'little')
                    state[step['store']] = value
                elif operation == 'read_bytes':
                    length = int(step['length'])
                    value = havoc.read_memory(handle, address, length)
                    state[step['store']] = value
                    addresses[step['store']] = address
                else:
                    raise ValueError('不支持的步骤操作：' + operation)
            ready = True
            for name, spec in outputs.items():
                value = state.get(name)
                expected_length = int(spec['length'])
                if not isinstance(value, (bytes, bytearray)):
                    ready = False
                elif len(value) != expected_length:
                    ready = False
                elif not any(value):
                    ready = False
            if ready:
                found_state = state
                found_addresses = addresses
                break
        except (OSError, KeyError, ValueError) as error:
            last_error = error
        time.sleep(0.2)
    if found_state is None:
        raise RuntimeError('Instance 指针链尚未就绪：' + _error_text(last_error))

    metadata_validation = None
    if extractor.get('validation', {}).get('metadata_package'):
        try:
            key_match, iv_match, agent_match, metadata_error = havoc.validate_metadata(
                handle, extractor, found_state
            )
            metadata_validation = {
                'key_matches_metadata': bool(key_match),
                'iv_matches_metadata': bool(iv_match),
                'agent_id_matches': bool(agent_match),
                'error': metadata_error,
            }
        except Exception as error:
            metadata_validation = {'error': _error_text(error)}

    records = []
    for output_name, spec in outputs.items():
        value = found_state[output_name]
        address = found_addresses.get(output_name, 0)
        if output_name == 'aes_key':
            material = 'Havoc 应用层 AES-256 Key'
        elif output_name == 'aes_iv':
            material = 'Havoc 应用层 AES IV'
        else:
            material = output_name
        details = {
            'module_base': _hex_address(found_state.get('module_base')),
            'instance': _hex_address(found_state.get('instance')),
            'key_pointer': _hex_address(found_state.get('key_pointer')),
            'iv_pointer': _hex_address(found_state.get('iv_pointer')),
        }
        if metadata_validation is not None:
            details['metadata_validation'] = metadata_validation
        records.append(KeyRecord(
            extractor_id=extractor.get('id', ''),
            engine='module_pointer_chain',
            material=material,
            role=output_name,
            address=int(address),
            length=len(value),
            value=bytes(value),
            object_address=found_state.get('instance') if isinstance(found_state.get('instance'), int) else None,
            details=details,
        ))
    return records, metadata_validation


def _scan_kdbm(handle, extractor):
    """按规则扫描 BCRYPT_KEY_DATA_BLOB（KDBM）候选。"""
    scan = extractor.get('scan', {})
    magic_bytes_text = scan.get('magic_bytes')
    if magic_bytes_text:
        magic = bytes.fromhex(magic_bytes_text.replace(' ', ''))
    else:
        magic = str(scan.get('magic', 'KDBM')).encode('ascii')
    header_size = int(scan.get('header_size', 12))
    key_size_offset = int(scan.get('key_data_size_offset', 8))
    name_length_offset = int(scan.get('name_length_offset', 12))
    accepted_sizes = []
    for value in scan.get('accepted_key_sizes', []):
        accepted_sizes.append(int(value))
    if not accepted_sizes:
        accepted_sizes = [32, 48]

    records = []
    seen = set()
    for region_base, region_size in memory.private_regions(handle):
        position = 0
        while position < region_size:
            length = min(CHUNK_SIZE + len(magic), region_size - position)
            chunk_base = region_base + position
            try:
                chunk = memory.read_memory(handle, chunk_base, length)
            except OSError:
                position += CHUNK_SIZE
                continue
            search = 0
            while True:
                found = chunk.find(magic, search)
                if found < 0:
                    break
                search = found + 1
                address = chunk_base + found
                try:
                    header = memory.read_memory(handle, address, header_size + 8)
                except OSError:
                    continue
                if key_size_offset + 4 > len(header) or name_length_offset + 4 > len(header):
                    continue
                key_data_size = int.from_bytes(
                    header[key_size_offset:key_size_offset + 4], 'little'
                )
                name_length = int.from_bytes(
                    header[name_length_offset:name_length_offset + 4], 'big'
                )
                if name_length < 0 or name_length > 1024 * 1024:
                    continue
                key_size = key_data_size - 4 - name_length
                if key_size not in accepted_sizes:
                    continue
                key_data_offset = header_size + 4 + name_length
                key_address = address + key_data_offset
                marker = (address, key_address, key_size)
                if marker in seen:
                    continue
                seen.add(marker)
                try:
                    name_bytes = memory.read_memory(handle, address + header_size + 4, name_length)
                    key_bytes = memory.read_memory(handle, key_address, key_size)
                except OSError:
                    continue
                algorithm_name = name_bytes.decode('utf-16le', errors='replace').rstrip('\x00')
                records.append(KeyRecord(
                    extractor_id=extractor.get('id', ''),
                    engine='process_memory_scan',
                    material='Havoc TLS 1.3 traffic secret（KDBM 候选）',
                    role='tls13_traffic_secret',
                    address=key_address,
                    length=key_size,
                    value=key_bytes,
                    object_address=address,
                    details={
                        'kdbm_address': _hex_address(address),
                        'key_data_address': _hex_address(key_address),
                        'key_data_size': key_data_size,
                        'name_length': name_length,
                        'algorithm_name': algorithm_name,
                        'structure': 'BCRYPT_KEY_DATA_BLOB',
                    },
                ))
            position += CHUNK_SIZE
    return records, None


def _scan_sliver(handle, extractor):
    """按 Go tls.Conn 结构规则扫描 in/out trafficSecret 切片。"""
    structure = extractor.get('structure', {})
    conn_size = int(structure.get('conn_size', 0))
    fields = structure.get('fields', {})
    absolute_offsets = structure.get('absolute_traffic_secret_offsets', {})
    half_conn = structure.get('half_conn', {})
    traffic_secret = half_conn.get('traffic_secret', {})
    slice_layout = traffic_secret.get('slice_layout', {})
    pointer_offset = int(slice_layout.get('pointer', 0))
    length_offset = int(slice_layout.get('length', 8))
    capacity_offset = int(slice_layout.get('capacity', 16))
    allowed_lengths = []
    for value in traffic_secret.get('allowed_lengths', []):
        allowed_lengths.append(int(value))
    if not allowed_lengths:
        allowed_lengths = [32, 48]
    in_offset = int(absolute_offsets.get('in'))
    out_offset = int(absolute_offsets.get('out'))
    if conn_size <= 0 or not fields:
        raise ValueError('Sliver 规则缺少 conn_size 或 fields。')

    length_patterns = []
    for value in allowed_lengths:
        length_patterns.append(struct.pack('<Q', value))
    records = []
    seen_bases = set()
    for region_base, region_size in memory.private_regions(handle):
        position = 0
        while position < region_size:
            length = min(CHUNK_SIZE + 8, region_size - position)
            chunk_base = region_base + position
            try:
                chunk = memory.read_memory(handle, chunk_base, length)
            except OSError:
                position += CHUNK_SIZE
                continue
            for pattern in length_patterns:
                search = 0
                while True:
                    found = chunk.find(pattern, search)
                    if found < 0:
                        break
                    search = found + 1
                    in_length_position = chunk_base + found
                    candidate_base = in_length_position - (in_offset + length_offset)
                    if candidate_base % 8 != 0:
                        continue
                    if candidate_base < region_base:
                        continue
                    if candidate_base + conn_size > region_base + region_size:
                        continue
                    if candidate_base in seen_bases:
                        continue
                    seen_bases.add(candidate_base)
                    try:
                        raw = memory.read_memory(handle, candidate_base, conn_size)
                    except OSError:
                        continue
                    if not _sliver_structure_valid(raw, fields, in_offset, out_offset, pointer_offset,
                                                   length_offset, capacity_offset, allowed_lengths):
                        continue
                    for direction, material_spec in extractor.get('materials', {}).items():
                        structure_offset = int(material_spec.get('structure_offset', 0))
                        slice_pointer = int.from_bytes(
                            raw[structure_offset + pointer_offset:structure_offset + pointer_offset + 8],
                            'little',
                        )
                        slice_length = int.from_bytes(
                            raw[structure_offset + length_offset:structure_offset + length_offset + 8],
                            'little',
                        )
                        slice_capacity = int.from_bytes(
                            raw[structure_offset + capacity_offset:structure_offset + capacity_offset + 8],
                            'little',
                        )
                        if not memory.is_user_pointer(slice_pointer):
                            continue
                        try:
                            secret_bytes = memory.read_memory(handle, slice_pointer, slice_length)
                        except OSError:
                            continue
                        records.append(KeyRecord(
                            extractor_id=extractor.get('id', ''),
                            engine='process_memory_structure_scan',
                            material='Sliver Go TLS 1.3 traffic secret',
                            role=direction,
                            address=slice_pointer,
                            length=slice_length,
                            value=secret_bytes,
                            object_address=candidate_base,
                            details={
                                'conn_address': _hex_address(candidate_base),
                                'direction': direction,
                                'slice_address': _hex_address(candidate_base + structure_offset),
                                'slice_pointer': _hex_address(slice_pointer),
                                'slice_length': slice_length,
                                'slice_capacity': slice_capacity,
                                'cipher_suite': hex(int.from_bytes(
                                    raw[int(fields.get('cipher_suite', {}).get('offset', 100)):
                                        int(fields.get('cipher_suite', {}).get('offset', 100)) + 2],
                                    'little',
                                )),
                                'version': hex(int.from_bytes(
                                    raw[int(fields.get('version', {}).get('offset', 72)):
                                        int(fields.get('version', {}).get('offset', 72)) + 2],
                                    'little',
                                )),
                                'go_version': structure.get('go_version'),
                            },
                        ))
            position += CHUNK_SIZE
    return records, None


def _sliver_structure_valid(raw, fields, in_offset, out_offset, pointer_offset,
                            length_offset, capacity_offset, allowed_lengths):
    is_client = fields.get('is_client', {})
    handshake = fields.get('is_handshake_complete', {})
    version = fields.get('version', {})
    cipher = fields.get('cipher_suite', {})
    is_client_offset = int(is_client.get('offset', 0))
    is_client_size = int(is_client.get('size', 1))
    if int.from_bytes(raw[is_client_offset:is_client_offset + is_client_size], 'little') != int(is_client.get('expected', 1)):
        return False
    handshake_offset = int(handshake.get('offset', 0))
    handshake_size = int(handshake.get('size', 4))
    if int.from_bytes(raw[handshake_offset:handshake_offset + handshake_size], 'little') != int(handshake.get('expected', 1)):
        return False
    version_offset = int(version.get('offset', 0))
    version_size = int(version.get('size', 2))
    if int.from_bytes(raw[version_offset:version_offset + version_size], 'little') != int(version.get('expected', 0)):
        return False
    cipher_offset = int(cipher.get('offset', 0))
    cipher_size = int(cipher.get('size', 2))
    cipher_value = int.from_bytes(raw[cipher_offset:cipher_offset + cipher_size], 'little')
    allowed_ciphers = [int(value) for value in cipher.get('allowed', [])]
    if allowed_ciphers and cipher_value not in allowed_ciphers:
        return False
    in_pointer = int.from_bytes(raw[in_offset + pointer_offset:in_offset + pointer_offset + 8], 'little')
    in_length = int.from_bytes(raw[in_offset + length_offset:in_offset + length_offset + 8], 'little')
    in_capacity = int.from_bytes(raw[in_offset + capacity_offset:in_offset + capacity_offset + 8], 'little')
    out_pointer = int.from_bytes(raw[out_offset + pointer_offset:out_offset + pointer_offset + 8], 'little')
    out_length = int.from_bytes(raw[out_offset + length_offset:out_offset + length_offset + 8], 'little')
    out_capacity = int.from_bytes(raw[out_offset + capacity_offset:out_offset + capacity_offset + 8], 'little')
    if in_length not in allowed_lengths or out_length not in allowed_lengths:
        return False
    if in_length != out_length:
        return False
    if in_capacity < in_length or out_capacity < out_length:
        return False
    if not memory.is_user_pointer(in_pointer) or not memory.is_user_pointer(out_pointer):
        return False
    return True


def _scan_asyncrat(rule):
    """校验载荷进程后，只读扫描 lsass 中的 5lss 主密钥结构。"""
    extractor = rule['extractors'][0]
    scan = extractor.get('scan', {})
    allowed_versions = []
    for value in scan.get('allowed_versions', []):
        allowed_versions.append(int(value))
    secret_offset = int(scan.get('master_secret_offset', 28))
    secret_length = int(scan.get('master_secret_length', 48))
    try:
        lsass_pid, lsass_handle = memory.open_lsass_read()
    except Exception as error:
        protection = memory.lsa_protection_values()
        raise RuntimeError(
            _error_text(error) + '；LSA Protection=' + repr(protection)
        ) from error
    try:
        lsass_image = havoc.image_path(lsass_handle)
        lsass_sha256 = memory.file_sha256(lsass_image)
        lsass_identity = ProcessIdentity(
            pid=lsass_pid,
            name=Path(lsass_image).name,
            image=lsass_image,
            sha256=lsass_sha256,
        )
        structures, versions = asyncrat.scan_lsass_5lss(lsass_handle)
    finally:
        memory.close_handle(lsass_handle)

    records = []
    for structure in structures:
        if allowed_versions and int(structure['version']) not in allowed_versions:
            continue
        raw = structure.get('raw', b'')
        if secret_offset + secret_length > len(raw):
            continue
        records.append(KeyRecord(
            extractor_id=extractor.get('id', ''),
            engine='lsass_memory_structure_scan',
            material='AsyncRAT TLS 1.0 master secret',
            role='tls10_master_secret',
            address=int(structure['address']) + secret_offset,
            length=secret_length,
            value=bytes(raw[secret_offset:secret_offset + secret_length]),
            object_address=int(structure['address']),
            details={
                'structure_address': _hex_address(int(structure['address'])),
                'structure_size': int(structure['size']),
                'structure_version': hex(int(structure['version'])),
                'lsass_pid': lsass_pid,
                'lsass_image': lsass_image,
                'observed_versions': {hex(key): value for key, value in versions.items()},
            },
        ))
    scan_result = _extractor_result(extractor, records)
    if not records:
        scan_result['status'] = 'empty'
    return lsass_identity, records, [scan_result], versions


def scan_rule(rule_path, target_pid=None):
    """执行一次规则解析，返回可直接 JSON 序列化的报告。"""
    report = {
        'status': 'failed',
        'error': None,
        'rule': None,
        'payload': None,
        'targets': [],
        'warnings': [],
        'limitations': [
            '本测试版只做只读内存解析，不启动样本、不使用 Frida/Hook/注入，也不修改目标进程。',
            '本测试版尚未把密钥与 TLS 或应用层流量做交叉验证；密钥候选需由中心或后续流量分析验证。',
            '解析结果保存在本次页面响应中，不写入磁盘。',
        ],
        'generated_at': datetime.now().astimezone().isoformat(timespec='seconds'),
    }
    try:
        rule = load_rule(rule_path)
    except Exception as error:
        report['error'] = _error_text(error)
        return report
    report = _base_report(rule)
    report['rule'] = rule_summary(rule)
    try:
        tool = rule['tool']
        payload_pid = _resolve_payload_pid(rule, target_pid)
        payload_handle, payload_info = memory.open_verified_process(
            payload_pid, rule['fixed_build']['sha256']
        )
        payload_identity = _identity_from_open_result(payload_info)
        report['payload'] = payload_identity.to_dict()
        target = {
            'role': 'payload',
            'process': payload_identity.to_dict(),
            'extractor_results': [],
            'keys': [],
        }
        if tool == 'asyncrat':
            memory.close_handle(payload_handle)
            payload_handle = None
            lsass_identity, records, results, versions = _scan_asyncrat(rule)
            target = {
                'role': 'lsass',
                'process': lsass_identity.to_dict(),
                'extractor_results': results,
                'keys': [record.to_dict() for record in records],
            }
            if not records:
                report['warnings'].append(
                    '未找到符合规则版本的 5lss 候选；观测到的版本=' + repr(versions)
                )
        else:
            all_records = []
            extractor_results = []
            for extractor in rule['extractors']:
                try:
                    if extractor.get('type') == 'module_pointer_chain':
                        records, _ = _scan_module_pointer_chain(payload_handle, extractor)
                    elif extractor.get('type') == 'process_memory_scan':
                        records, _ = _scan_kdbm(payload_handle, extractor)
                    elif extractor.get('type') == 'process_memory_structure_scan':
                        records, _ = _scan_sliver(payload_handle, extractor)
                    else:
                        raise ValueError('当前测试版不支持的提取器类型：' + str(extractor.get('type')))
                    all_records.extend(records)
                    extractor_results.append(_extractor_result(extractor, records))
                    if not records:
                        report['warnings'].append(
                            '提取器 ' + str(extractor.get('id')) + ' 未找到密钥候选。'
                        )
                except Exception as error:
                    result = _extractor_result(extractor, [], error)
                    extractor_results.append(result)
                    report['warnings'].append(
                        '提取器 ' + str(extractor.get('id')) + ' 失败：' + _error_text(error)
                    )
            target['extractor_results'] = extractor_results
            target['keys'] = [record.to_dict() for record in all_records]
        report['targets'].append(target)
    except Exception as error:
        report['error'] = _error_text(error)
        report['status'] = 'failed'
        return report

    key_count = 0
    for target in report['targets']:
        target_key_count = 0
        for key in target['keys']:
            target_key_count += 1
        key_count += target_key_count
    if key_count > 0:
        report['status'] = 'succeeded'
        report['error'] = None
    else:
        report['status'] = 'failed'
        report['error'] = '规则解析完成，但未找到密钥候选。请确认样本已经建立目标会话，且当前权限可读取目标内存。'
    return report
