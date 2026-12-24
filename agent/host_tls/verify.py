"""宿主机 TLS 会话密钥地址的离线解密验证（Schannel 与 Go crypto/tls）。"""

import hashlib
import hmac
import json
import re
from pathlib import Path

import config
from Crypto.Cipher import AES, ChaCha20_Poly1305

from .models import HostTlsError

RUN_ID_PATTERN = re.compile(r'^[A-Za-z0-9_.-]+$')


def _hkdf_expand(secret, info, length, hashmod=hashlib.sha256):
    """TLS 1.3 使用的 HKDF-Expand；默认 HMAC-SHA256，SHA384 用于 AES-256-GCM。"""
    output = b''
    block = b''
    counter = 1
    while len(output) < length:
        block = hmac.new(secret, block + info + bytes([counter]), hashmod).digest()
        output += block
        counter += 1
    return output[:length]


def _expand_label(secret, label, length, hashmod=hashlib.sha256):
    """TLS 1.3 HKDF-Expand-Label，用于从 traffic secret 派生 key/IV。"""
    full_label = b'tls13 ' + label.encode('ascii')
    info = length.to_bytes(2, 'big') + bytes([len(full_label)]) + full_label + b'\x00'
    return _hkdf_expand(secret, info, length, hashmod)


def _preview(plaintext, limit=160):
    """把解密结果转为可读片段，非打印字符用点号替代。"""
    text = plaintext[:limit]
    characters = []
    for value in text:
        if 32 <= value < 127:
            characters.append(chr(value))
        else:
            characters.append('.')
    return ''.join(characters)


def _run_directory(run_id):
    if not isinstance(run_id, str) or not RUN_ID_PATTERN.match(run_id) or run_id in ('.', '..'):
        raise HostTlsError('运行编号无效。')
    root = Path(config.HOST_TLS_OUTPUT_ROOT).resolve()
    target = (root / run_id).resolve()
    if root not in target.parents:
        raise HostTlsError('运行编号无效。')
    return target


GO_TLS_LABEL_DIRECTIONS = {
    'CLIENT_HANDSHAKE_TRAFFIC_SECRET': 'client_to_server',
    'SERVER_HANDSHAKE_TRAFFIC_SECRET': 'server_to_client',
    'CLIENT_TRAFFIC_SECRET_0': 'client_to_server',
    'SERVER_TRAFFIC_SECRET_0': 'server_to_client',
}


def _go_ciphertext_parts(record_hex):
    """拆分 Go TLS 1.3 加密记录：完整记录头、密文和 tag。"""
    if not isinstance(record_hex, str) or not record_hex:
        return None
    try:
        raw = bytes.fromhex(record_hex)
    except ValueError:
        return None
    if len(raw) < 22 or raw[0] != 23:
        return None
    declared_length = int.from_bytes(raw[3:5], 'big')
    if declared_length != len(raw) - 5:
        return None
    return raw[:5], raw[5:-16], raw[-16:]


def _go_cipher_candidates(secret_length):
    """按 traffic secret 长度列出 TLS 1.3 可能的 AEAD 和 HKDF 哈希。"""
    candidates = []
    if secret_length == 32:
        candidates.append(('AES-128-GCM-SHA256', 16, hashlib.sha256, 'aes'))
        candidates.append(('ChaCha20-Poly1305-SHA256', 32, hashlib.sha256, 'chacha'))
    elif secret_length == 48:
        candidates.append(('AES-256-GCM-SHA384', 32, hashlib.sha384, 'aes'))
    return candidates


def _go_decrypt_one(key, iv, aead, header, ciphertext, tag, sequence):
    """用给定 sequence 尝试解密一条 TLS 1.3 记录。"""
    sequence_bytes = sequence.to_bytes(8, 'big')
    nonce_prefix = iv[:4]
    nonce_tail = int.from_bytes(iv[4:], 'big') ^ int.from_bytes(sequence_bytes, 'big')
    nonce = nonce_prefix + nonce_tail.to_bytes(8, 'big')
    try:
        if aead == 'aes':
            cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
            cipher.update(header)
            return cipher.decrypt_and_verify(ciphertext, tag)
        cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
        cipher.update(header)
        return cipher.decrypt_and_verify(ciphertext, tag)
    except (TypeError, ValueError):
        return None


def _go_find_sequence(key, iv, aead, header, ciphertext, tag, max_sequence):
    """TLS 1.3 记录序号从 0 开始；用 GCM/Poly1305 tag 验证找到正确序号。"""
    for sequence in range(max_sequence):
        plaintext = _go_decrypt_one(key, iv, aead, header, ciphertext, tag, sequence)
        if plaintext is not None:
            return sequence, plaintext
    return None


def _go_record_direction(record):
    direction = record.get('direction')
    if direction in ('client_to_server', 'server_to_client'):
        return direction
    api = record.get('api')
    if api == 'GoConnWrite':
        return 'client_to_server'
    if api == 'GoHalfConnDecrypt':
        return 'server_to_client'
    return None


def _verify_go_key(key, position, records):
    """用 Go TLS traffic secret 尝试解密本次捕获的 TLS 1.3 记录。"""
    address = key.get('address')
    secret_hex = key.get('secret_hex')
    label = key.get('label')
    result = {
        'index': position,
        'address': address,
        'label': label,
        'status': 'failed',
        'direction': None,
        'matched_records': 0,
        'plaintext_preview': None,
        'message': '',
    }
    if not isinstance(secret_hex, str) or not secret_hex:
        result['message'] = '该地址的记录中没有保存密钥材料，无法验证。'
        return result
    try:
        secret = bytes.fromhex(secret_hex)
    except ValueError:
        result['message'] = '密钥材料格式无效，无法验证。'
        return result
    direction = GO_TLS_LABEL_DIRECTIONS.get(label)
    if direction is None:
        result['message'] = '该密钥标签不受当前 Go TLS 验证器支持（仅支持 TLS 1.3 traffic secret）。'
        return result
    result['direction'] = direction
    if not records:
        result['status'] = 'no_records'
        result['message'] = '该次运行没有捕获到可用于验证的 TLS 记录。'
        return result

    direction_records = []
    for record in records:
        if isinstance(record, dict) and _go_record_direction(record) == direction:
            direction_records.append(record)
    if not direction_records:
        result['message'] = '本次捕获没有该密钥方向的可验证 TLS 记录。'
        return result

    candidates = _go_cipher_candidates(len(secret))
    if not candidates:
        result['message'] = '该交通密钥长度不受当前 Go TLS 验证器支持。'
        return result

    configured_sequence = int(getattr(config, 'HOST_TLS_GO_MAX_SEQUENCE', 256))
    max_sequence = configured_sequence
    if max_sequence > len(direction_records):
        max_sequence = len(direction_records)
    if max_sequence < 1:
        max_sequence = 1

    prepared_candidates = []
    for name, key_length, hashmod, aead in candidates:
        derived_key = _expand_label(secret, 'key', key_length, hashmod)
        derived_iv = _expand_label(secret, 'iv', 12, hashmod)
        prepared_candidates.append((name, derived_key, derived_iv, aead))

    prepared_records = []
    for record in direction_records:
        parts = _go_ciphertext_parts(record.get('record_hex'))
        if parts is not None:
            prepared_records.append((record, parts))
    if not prepared_records:
        result['message'] = '本次捕获的 TLS 记录格式不受当前 Go TLS 验证器支持。'
        return result

    matches = []
    for record, parts in prepared_records:
        header, ciphertext, tag = parts
        for name, derived_key, derived_iv, aead in prepared_candidates:
            found = _go_find_sequence(derived_key, derived_iv, aead, header, ciphertext, tag, max_sequence)
            if found is None:
                continue
            matches.append((record, name, found[0], found[1]))
            break

    if not matches:
        result['message'] = (
            '未能用该地址的密钥材料解密任何已捕获的 TLS 记录（尝试了 TLS 1.3 序号 0 到 '
            + str(max_sequence - 1) + '）。'
        )
        return result

    direction_text = '客户端→服务端'
    if direction == 'server_to_client':
        direction_text = '服务端→客户端'
    record, cipher_name, sequence, plaintext = matches[0]
    result.update({
        'status': 'passed',
        'matched_records': len(matches),
        'plaintext_preview': _preview(plaintext),
        'cipher': cipher_name,
        'sequence': sequence,
        'message': (
            '验证通过：该地址的密钥材料可解密 ' + str(len(matches))
            + ' 条 TLS 记录（' + direction_text + '，' + cipher_name + '）。'
        ),
    })
    return result


def verify_run_key(run_id, key_index):
    """用运行期间保存的 TLS 记录密文和地址处密钥材料复核解密。"""
    directory = _run_directory(run_id)
    evidence_path = directory / 'evidence.json'
    if not evidence_path.is_file():
        return {
            'index': key_index,
            'status': 'no_evidence',
            'message': '该次运行没有保存验证证据（旧版本结果请重新分析）。',
        }
    try:
        evidence = json.loads(evidence_path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as error:
        return {
            'index': key_index,
            'status': 'no_evidence',
            'message': '验证证据无法读取：' + str(error),
        }
    keys = evidence.get('keys')
    records = evidence.get('records')
    if not isinstance(keys, list) or not isinstance(records, list):
        return {
            'index': key_index,
            'status': 'no_evidence',
            'message': '验证证据格式不完整。',
        }
    try:
        position = int(key_index)
    except (TypeError, ValueError):
        raise HostTlsError('密钥序号无效。') from None
    if position < 1 or position > len(keys):
        raise HostTlsError('密钥序号超出范围。')
    key = keys[position - 1]
    engine = evidence.get('engine')
    if engine == 'go_tls' or (isinstance(key, dict) and key.get('label') in GO_TLS_LABEL_DIRECTIONS):
        return _verify_go_key(key, position, records)
    address = key.get('address')
    secret_hex = key.get('secret_hex')
    result = {
        'index': position,
        'address': address,
        'status': 'failed',
        'direction': None,
        'matched_records': 0,
        'plaintext_preview': None,
        'message': '',
    }
    if not isinstance(secret_hex, str) or not secret_hex:
        result['message'] = '该地址的记录中没有保存密钥材料，无法验证。'
        return result
    try:
        secret = bytes.fromhex(secret_hex)
    except ValueError:
        result['message'] = '密钥材料格式无效，无法验证。'
        return result
    if not records:
        result['status'] = 'no_records'
        result['message'] = '该次运行没有捕获到可用于验证的 TLS 记录。'
        return result
    matches = []
    for key_length in (16, 32):
        derived_key = _expand_label(secret, 'key', key_length)
        for record in records:
            try:
                nonce = bytes.fromhex(record['nonce_hex'])
                aad = bytes.fromhex(record['aad_hex'])
                tag = bytes.fromhex(record['tag_hex'])
                ciphertext = bytes.fromhex(record['ciphertext_hex'])
                cipher = AES.new(derived_key, AES.MODE_GCM, nonce=nonce)
                cipher.update(aad)
                plaintext = cipher.decrypt_and_verify(ciphertext, tag)
            except (KeyError, TypeError, ValueError):
                continue
            matches.append((record, key_length, plaintext))
    if not matches:
        result['message'] = '未能用该地址的密钥材料解密任何已捕获的 TLS 记录。'
        return result
    record, key_length, plaintext = matches[0]
    api = record.get('api')
    if api == 'BCryptEncrypt':
        direction = 'client_to_server'
        direction_text = '客户端→服务端'
    else:
        direction = 'server_to_client'
        direction_text = '服务端→客户端'
    result.update({
        'status': 'passed',
        'direction': direction,
        'matched_records': len(matches),
        'plaintext_preview': _preview(plaintext),
        'key_length': key_length,
        'message': '验证通过：该地址的密钥材料可解密 ' + str(len(matches)) + ' 条 TLS 记录（' + direction_text + '）。',
    })
    return result
