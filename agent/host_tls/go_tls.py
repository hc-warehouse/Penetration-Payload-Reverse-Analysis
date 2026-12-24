"""Go TLS 载荷的检测、符号解析与 C2 端点提取。"""

from __future__ import annotations

import json
import mmap
import re
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

import pefile

import config
from .models import HostTlsError

GO_BUILDINFO_MAGIC = b'\xff Go buildinf:'
SLIVER_MODULE_MARKER = b'github.com/bishopfox/sliver'
GO_TLS_KEYLOG_SYMBOL = b'crypto/tls.(*Config).writeKeyLog'

# 当前 Go TLS 采集需要的三个函数；字段名与 Frida 脚本中的名字一致。
GO_TLS_SYMBOLS = {
    'writeKeyLog': 'crypto/tls.(*Config).writeKeyLog',
    'connWrite': 'crypto/tls.(*Conn).write',
    'halfConnDecrypt': 'crypto/tls.(*halfConn).decrypt',
}

# Go 常量表会把相邻字符串直接拼在一起，因此这里只提取 scheme://host[:port]，
# 不依赖后续字符串边界；带显式端口的候选优先，用于标识不同 C2/上传端口。
C2_ENDPOINT_PATTERN = re.compile(
    rb'(?:https?|mtls)://(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9._-]+)(?::\d{1,5})?'
)
C2_DEFAULT_PORTS = {
    'https': 443,
    'http': 80,
    'mtls': 8888,
}
DOCUMENTATION_HOSTS = {'go.dev', 'golang.org', 'protobuf.dev', 'google.com'}


def _extract_c2_urls(data):
    """从 Go 二进制中提取 C2 端点，返回 scheme://host[:port] 形式。"""
    endpoints = []
    with_port = []
    seen = set()
    for match in C2_ENDPOINT_PATTERN.finditer(data):
        text = match.group(0).decode('ascii', 'ignore').rstrip('.,;)]}')
        if not text or text in seen:
            continue
        seen.add(text)
        endpoints.append(text)
        try:
            parsed = urlsplit(text)
            if parsed.port is not None:
                with_port.append(text)
        except ValueError:
            pass
        if len(endpoints) >= 64:
            break

    # 有显式端口时，优先报告这些端点；否则做一次保守的域名过滤，
    # 避免把 Go 文档地址当成本次 C2 端口。
    if with_port:
        return with_port[:20]

    filtered = []
    for text in endpoints:
        try:
            host = urlsplit(text).hostname
        except ValueError:
            continue
        if not host or host in DOCUMENTATION_HOSTS:
            continue
        if '.' not in host and host != 'localhost':
            continue
        filtered.append(text)
        if len(filtered) >= 20:
            break
    return filtered


def inspect_go_payload(path):
    """返回 Go/Sliver 检测信息；不是 Go TLS 目标时返回 None。"""
    source = Path(path)
    try:
        with source.open('rb') as stream:
            with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
                has_buildinfo = data.find(GO_BUILDINFO_MAGIC) != -1
                has_sliver = data.find(SLIVER_MODULE_MARKER) != -1
                has_tls_symbol = data.find(GO_TLS_KEYLOG_SYMBOL) != -1
                if not (has_buildinfo or has_sliver or has_tls_symbol):
                    return None
                c2_urls = _extract_c2_urls(data)
    except OSError as error:
        raise HostTlsError('无法读取 Go TLS 载荷：' + str(error)) from None

    info = {
        'engine': 'go_tls',
        'has_buildinfo': has_buildinfo,
        'has_sliver_marker': has_sliver,
        'has_tls_symbol': has_tls_symbol,
        'c2_urls': c2_urls,
    }
    return info


def endpoints_to_ports(urls):
    """从 C2 端点提取端口；无显式端口时使用协议默认端口。"""
    ports = []
    for url in urls:
        try:
            parsed = urlsplit(url)
            port = parsed.port
        except ValueError:
            continue
        if port is None:
            port = C2_DEFAULT_PORTS.get(parsed.scheme)
        if isinstance(port, int) and 0 < port < 65536 and port not in ports:
            ports.append(port)
    return ports


def resolve_go_tls_symbols(path):
    """用项目自带 rabin2 解析 Go 函数地址，返回相对映像基址的 RVA。"""
    source = Path(path)
    rabin2 = Path(config.RABIN2_PATH)
    if not rabin2.is_file():
        raise HostTlsError('Go TLS 符号解析需要项目自带 rabin2：' + str(rabin2))
    try:
        completed = subprocess.run(
            [str(rabin2), '-s', '-j', str(source)],
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            timeout=config.HOST_TLS_SYMBOL_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise HostTlsError('rabin2 解析 Go TLS 符号失败：' + str(error)) from None
    if completed.returncode != 0 or not completed.stdout.strip():
        detail = completed.stderr.strip()
        if not detail:
            detail = 'rabin2 未返回符号信息。'
        raise HostTlsError('rabin2 解析 Go TLS 符号失败：' + detail)

    try:
        entries = json.loads(completed.stdout)
    except (TypeError, ValueError) as error:
        raise HostTlsError('rabin2 符号结果无法解析：' + str(error)) from None
    if isinstance(entries, dict):
        entries = entries.get('symbols')
    if not isinstance(entries, list):
        raise HostTlsError('rabin2 符号结果格式无效。')

    needed = {}
    for field, symbol in GO_TLS_SYMBOLS.items():
        needed[symbol] = field
    found = {}
    for entry in entries:
        if not isinstance(entry, dict) or entry.get('type') != 'FUNC':
            continue
        name = entry.get('realname') or entry.get('name')
        if name in needed and needed[name] not in found:
            found[needed[name]] = entry

    missing = []
    for field in GO_TLS_SYMBOLS:
        if field not in found:
            missing.append(GO_TLS_SYMBOLS[field])
    if missing:
        raise HostTlsError(
            '未找到 Go TLS 符号（可能被 Garble 混淆，当前仅支持 --debug / --skip-symbols 构建）：'
            + '、'.join(missing)
        )

    try:
        executable = pefile.PE(str(source), fast_load=True)
        image_base = executable.OPTIONAL_HEADER.ImageBase
    except Exception as error:
        raise HostTlsError('读取 PE 映像基址失败：' + str(error)) from None
    finally:
        try:
            executable.close()
        except Exception:
            pass

    targets = {}
    for field, entry in found.items():
        try:
            virtual_address = int(entry.get('vaddr', 0))
        except (TypeError, ValueError):
            raise HostTlsError('Go TLS 符号地址无效：' + GO_TLS_SYMBOLS[field]) from None
        rva = virtual_address - image_base
        if rva <= 0:
            raise HostTlsError('Go TLS 符号地址小于映像基址：' + GO_TLS_SYMBOLS[field])
        targets[field] = rva
    return targets
