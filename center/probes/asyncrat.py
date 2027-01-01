"""从 AsyncRAT 客户端样本的加密配置中读取版本等 facts。

该探针只在中心侧运行，做静态文件解析；它不打开进程、不读取 lsass，也不
调用主机组件。版本来自样本配置中的 Version 字段，而不是文件名或固定哈希。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
from pathlib import Path

from Crypto.Cipher import AES

SALT = bytes([
    0xBF, 0xEB, 0x1E, 0x56, 0xFB, 0xCD, 0x97, 0x3B,
    0xB2, 0x19, 0x02, 0x24, 0x30, 0xA5, 0x78, 0x43,
    0x00, 0x3D, 0x56, 0x44, 0xD2, 0x1E, 0x62, 0xB9,
    0xD4, 0xF1, 0x80, 0xE7, 0xE6, 0xC3, 0x39, 0x41,
])
VERSION_PATTERN = re.compile(r'^\d+\.\d+\.\d+[A-Za-z]?$')
PORTS_PATTERN = re.compile(r'^\d+(?:,\d+)*$')
BASE64_PATTERNS = [
    re.compile(rb'[A-Za-z0-9+/]{40,}={0,2}'),
    re.compile(rb'(?:[A-Za-z0-9+/]\x00){40,}(?:=\x00){0,2}'),
]


def extract_base64_candidates(data):
    """从原始文件中收集可能是配置字段的 Base64 字符串。"""
    candidates = []
    for pattern in BASE64_PATTERNS:
        for match in pattern.finditer(data):
            raw = match.group(0)
            if b'\x00' in raw[:20]:
                text = raw.decode('utf-16le', 'ignore')
            else:
                text = raw.decode('ascii', 'ignore')
            text = text.strip()
            if text not in candidates:
                candidates.append(text)
    return candidates


def derive_keys(key_bytes):
    """按 AsyncRAT Aes256 的 PBKDF2-HMAC-SHA1 参数派生加密和认证密钥。"""
    derived = hashlib.pbkdf2_hmac('sha1', key_bytes, SALT, 50000, 96)
    return derived[:32], derived[32:]


def decrypt_value(candidate_text, encryption_key, auth_key):
    """解密一个 HMAC|IV|Ciphertext 格式的配置字段；失败返回 None。"""
    try:
        raw = base64.b64decode(candidate_text, validate=True)
    except Exception:
        return None
    if len(raw) < 48:
        return None
    expected_mac = hmac.new(auth_key, raw[32:], hashlib.sha256).digest()
    if not hmac.compare_digest(raw[:32], expected_mac):
        return None
    try:
        ciphertext = raw[48:]
        plain = AES.new(encryption_key, AES.MODE_CBC, raw[32:48]).decrypt(ciphertext)
    except Exception:
        return None
    if not plain:
        return None
    padding = plain[-1]
    if padding < 1 or padding > 16:
        return None
    if plain[-padding:] != bytes([padding]) * padding:
        return None
    try:
        return plain[:-padding].decode('utf-8')
    except UnicodeDecodeError:
        return None


def decrypt_config_fields(data):
    """尝试从样本中恢复加密配置字段。返回 (字段列表, 配置密钥是否找到)。"""
    candidates = extract_base64_candidates(data)
    key_candidates = []
    for candidate in candidates:
        try:
            raw = base64.b64decode(candidate, validate=True)
        except Exception:
            continue
        if len(raw) == 32:
            key_candidates.append((candidate, raw))

    for key_text, key_bytes in key_candidates:
        encryption_key, auth_key = derive_keys(key_bytes)
        fields = []
        for candidate in candidates:
            if candidate == key_text:
                continue
            plain = decrypt_value(candidate, encryption_key, auth_key)
            if plain is not None:
                fields.append(plain)
        if fields:
            return fields, True
    return [], False


def config_version(fields):
    """从解密字段中取版本字符串。"""
    for field in fields:
        if VERSION_PATTERN.match(field):
            return field
    return None


def config_ports(fields):
    """从解密字段中取端口列表；没有时返回空列表。"""
    for field in fields:
        if PORTS_PATTERN.match(field):
            return field
    return None


def config_hosts(fields):
    """从解密字段中取主机列表；没有时返回空列表。"""
    for field in fields:
        if ',' not in field:
            continue
        if PORTS_PATTERN.match(field):
            continue
        parts = field.split(',')
        looks_like_hosts = True
        for part in parts:
            if not part:
                looks_like_hosts = False
                break
            if not re.match(r'^[A-Za-z0-9_.-]+$', part):
                looks_like_hosts = False
                break
        if looks_like_hosts:
            return field
    return None


def pe_architecture(data):
    """从 PE 头读取架构，返回 x86/x64；无法识别时返回 None。"""
    if len(data) < 64 or data[:2] != b'MZ':
        return None
    pe_offset = int.from_bytes(data[0x3c:0x40], 'little')
    if pe_offset + 6 > len(data):
        return None
    if data[pe_offset:pe_offset + 4] != b'PE\0\0':
        return None
    machine = int.from_bytes(data[pe_offset + 4:pe_offset + 6], 'little')
    if machine == 0x14c:
        return 'x86'
    if machine == 0x8664:
        return 'x64'
    return None


def collect_facts(sample_path):
    """从 AsyncRAT 样本收集版本识别 facts 字典。"""
    path = Path(sample_path)
    data = path.read_bytes()
    fields, key_found = decrypt_config_fields(data)
    if not key_found:
        raise ValueError('未找到可解密的 AsyncRAT 配置密钥。')
    version = config_version(fields)
    if version is None:
        raise ValueError('已找到配置字段，但未找到版本字符串。')
    facts = {
        'family': 'asyncrat',
        'sha256': hashlib.sha256(data).hexdigest(),
        'size': len(data),
        'architecture': pe_architecture(data),
        'config_version': version,
        'config_ports': config_ports(fields),
        'config_hosts': config_hosts(fields),
        'config_field_count': len(fields),
        'source': 'asyncrat_encrypted_config_probe',
    }
    return facts
