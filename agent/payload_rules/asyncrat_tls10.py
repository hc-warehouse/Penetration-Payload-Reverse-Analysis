"""AsyncRAT 固定样本的 TLS 1.0 抓包解析和主密钥验证。

当前样本使用 Windows .NET SslStream / Schannel，协商 TLS 1.0 和
ECDHE-RSA-AES256-SHA。这个模块只负责离线解析和只读验证，不读取或导出
目标进程中的密钥；主密钥由静态规则从 lsass.exe 取到后交给此处验证。
"""

import hashlib
import hmac
import socket
import struct
from collections import defaultdict
from dataclasses import dataclass

from Crypto.Cipher import AES

TLS_VERSION_10 = b'\x03\x01'
ASYNC_RAT_CIPHER = 0x00C014
BLOCK_SIZE = 16
MAC_SIZE = 20
KEY_SIZE = 32
IV_SIZE = 16


@dataclass
class Tls10Session:
    """一条完成握手的 TLS 1.0 会话及双方加密记录。"""

    client_endpoint: tuple
    server_endpoint: tuple
    client_random: bytes
    server_random: bytes
    session_id: bytes
    cipher_suite: int
    client_encrypted: list
    server_encrypted: list


def read_pcap_packets(path):
    """读取经典 pcap 文件，返回完整数据包字节列表。"""
    raw = path.read_bytes()
    offset = 24
    packets = []
    while offset + 16 <= len(raw):
        _, _, caplen, _ = struct.unpack_from('<IIII', raw, offset)
        offset += 16
        if offset + caplen > len(raw):
            break
        packets.append(raw[offset:offset + caplen])
        offset += caplen
    return packets


def parse_tcp_frame(frame):
    """从以太网帧中取 IPv4/TCP 负载，非 IPv4/TCP 返回 None。"""
    if len(frame) < 14:
        return None
    if struct.unpack_from('!H', frame, 12)[0] != 0x0800:
        return None
    ip = frame[14:]
    if len(ip) < 20:
        return None
    header_length = (ip[0] & 0x0F) * 4
    total_length = struct.unpack_from('!H', ip, 2)[0]
    if total_length < header_length + 20 or len(ip) < total_length:
        return None
    ip = ip[:total_length]
    if ip[9] != 6:
        return None
    tcp = ip[header_length:]
    if len(tcp) < 20:
        return None
    source_ip = socket.inet_ntoa(ip[12:16])
    destination_ip = socket.inet_ntoa(ip[16:20])
    source_port, destination_port, sequence, _ = struct.unpack_from('!HHII', tcp, 0)
    data_offset = (tcp[12] >> 4) * 4
    payload = tcp[data_offset:]
    return source_ip, destination_ip, source_port, destination_port, sequence, payload


def reassemble_stream(segments):
    """按 TCP 序号重组单向数据；遇到缺口时保留缺口前的连续部分。"""
    data_segments = []
    for sequence, payload in segments:
        if payload:
            data_segments.append((sequence, payload))
    if not data_segments:
        return b''
    data_segments.sort()
    output = bytearray()
    next_sequence = data_segments[0][0]
    for sequence, payload in data_segments:
        if sequence > next_sequence:
            break
        if sequence < next_sequence:
            overlap = next_sequence - sequence
            if overlap >= len(payload):
                continue
            payload = payload[overlap:]
        output.extend(payload)
        next_sequence += len(payload)
    return bytes(output)


def parse_tls_records(stream):
    """把一条 TLS 字节流拆成 (记录类型, 版本, 负载)。"""
    records = []
    position = 0
    while position + 5 <= len(stream):
        record_type = stream[position]
        version = stream[position + 1:position + 3]
        length = struct.unpack_from('!H', stream, position + 3)[0]
        if position + 5 + length > len(stream):
            break
        payload = stream[position + 5:position + 5 + length]
        records.append((record_type, version, payload))
        position += 5 + length
    return records


def records_after_change_cipher_spec(records):
    """返回 ChangeCipherSpec 之后的加密记录。"""
    encrypted = []
    seen_change_cipher_spec = False
    for record_type, version, payload in records:
        if record_type == 20:
            seen_change_cipher_spec = True
            continue
        if seen_change_cipher_spec:
            encrypted.append((record_type, version, payload))
    return encrypted


def find_handshake(records, handshake_type):
    """找到指定类型的第一个明文握手记录。"""
    for record_type, version, payload in records:
        if record_type == 22 and payload:
            if payload[0] == handshake_type:
                return payload
    return None


def parse_server_hello(payload):
    """解析 ServerHello，返回版本、随机数、会话 ID 和密码套件。"""
    body = payload[4:]
    if len(body) < 35:
        return None
    version = body[0:2]
    random = body[2:34]
    session_id_length = body[34]
    session_id_end = 35 + session_id_length
    if len(body) < session_id_end + 2:
        return None
    session_id = body[35:session_id_end]
    cipher_suite = struct.unpack_from('!H', body, session_id_end)[0]
    return version, random, session_id, cipher_suite


def build_tls10_sessions(packets):
    """从抓包中筛出符合 AsyncRAT 固定版本的 TLS 1.0 会话。"""
    flows = defaultdict(list)
    for frame in packets:
        parsed = parse_tcp_frame(frame)
        if parsed is None:
            continue
        source_ip, destination_ip, source_port, destination_port, sequence, payload = parsed
        key = (source_ip, source_port, destination_ip, destination_port)
        flows[key].append((sequence, payload))

    sessions = []
    consumed = set()
    for client_key in list(flows.keys()):
        if client_key in consumed:
            continue
        client_records = parse_tls_records(reassemble_stream(flows[client_key]))
        client_hello = find_handshake(client_records, 1)
        if client_hello is None:
            continue

        client_ip, client_port, server_ip, server_port = client_key
        server_key = (server_ip, server_port, client_ip, client_port)
        server_segments = flows.get(server_key)
        if server_segments is None:
            continue
        server_records = parse_tls_records(reassemble_stream(server_segments))
        server_hello_payload = find_handshake(server_records, 2)
        if server_hello_payload is None:
            continue
        parsed_server = parse_server_hello(server_hello_payload)
        if parsed_server is None:
            continue
        version, server_random, session_id, cipher_suite = parsed_server
        if version != TLS_VERSION_10 or cipher_suite != ASYNC_RAT_CIPHER:
            continue

        client_random = client_hello[6:38]
        client_encrypted = records_after_change_cipher_spec(client_records)
        server_encrypted = records_after_change_cipher_spec(server_records)
        if not client_encrypted or not server_encrypted:
            continue

        sessions.append(Tls10Session(
            client_endpoint=(client_ip, client_port),
            server_endpoint=(server_ip, server_port),
            client_random=client_random,
            server_random=server_random,
            session_id=session_id,
            cipher_suite=cipher_suite,
            client_encrypted=client_encrypted,
            server_encrypted=server_encrypted,
        ))
        consumed.add(client_key)
        consumed.add(server_key)

    return sessions


def p_hash(secret, seed, digest_function, length):
    """实现 RFC 2246 的 P_hash。"""
    previous = hmac.new(secret, seed, digest_function).digest()
    output = bytearray()
    while len(output) < length:
        output.extend(hmac.new(secret, previous + seed, digest_function).digest())
        previous = hmac.new(secret, previous, digest_function).digest()
    return bytes(output[:length])


def prf10(secret, label, seed, length):
    """实现 TLS 1.0 的 PRF。"""
    label_seed = label.encode('ascii') + seed
    half = (len(secret) + 1) // 2
    md5_part = p_hash(secret[:half], label_seed, hashlib.md5, length)
    sha1_part = p_hash(secret[half:], label_seed, hashlib.sha1, length)
    output = bytearray()
    for left, right in zip(md5_part, sha1_part):
        output.append(left ^ right)
    return bytes(output)


def derive_key_block(master_secret, client_random, server_random):
    """TLS 1.0 / ECDHE-RSA-AES256-SHA 的 136 字节 key_block。"""
    return prf10(master_secret, 'key expansion', server_random + client_random, 136)


def check_first_encrypted_record(mac_secret, write_key, write_iv, record):
    """验证第一条加密记录是否为 Mac-then-Encrypt 的 Finished。"""
    record_type, version, payload = record
    if len(payload) == 0 or len(payload) % BLOCK_SIZE != 0:
        return False
    plaintext = AES.new(write_key, AES.MODE_CBC, write_iv).decrypt(payload)
    padding_length = plaintext[-1]
    if padding_length > BLOCK_SIZE - 1:
        return False
    if padding_length + 1 > len(plaintext):
        return False
    expected_padding = bytes([padding_length]) * (padding_length + 1)
    if plaintext[-(padding_length + 1):] != expected_padding:
        return False
    body = plaintext[:-(padding_length + 1)]
    if len(body) < MAC_SIZE:
        return False
    mac = body[-MAC_SIZE:]
    data = body[:-MAC_SIZE]
    if len(data) != 16 or data[0:4] != b'\x14\x00\x00\x0c':
        return False
    sequence = (0).to_bytes(8, 'big')
    mac_input = sequence + bytes([record_type]) + version + len(data).to_bytes(2, 'big') + data
    expected_mac = hmac.new(mac_secret, mac_input, hashlib.sha1).digest()
    return hmac.compare_digest(mac, expected_mac)


def validate_master_secret(session, master_secret):
    """用候选主密钥分别验证两个方向的 Finished 记录。"""
    if len(master_secret) != 48:
        return False, False
    if session.cipher_suite != ASYNC_RAT_CIPHER:
        return False, False
    block = derive_key_block(master_secret, session.client_random, session.server_random)
    client_ok = check_first_encrypted_record(
        block[0:20], block[40:72], block[104:120], session.client_encrypted[0]
    )
    server_ok = check_first_encrypted_record(
        block[20:40], block[72:104], block[120:136], session.server_encrypted[0]
    )
    return client_ok, server_ok
