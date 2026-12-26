"""只读进程访问、进程定位和内存区域枚举。"""

from __future__ import annotations

import ctypes
import hashlib
import sys
from pathlib import Path

AGENT_ROOT = Path(__file__).resolve().parent.parent
if str(AGENT_ROOT) not in sys.path:
    sys.path.insert(0, str(AGENT_ROOT))

from payload_rules import verify_asyncrat_static as asyncrat
from payload_rules import verify_havoc_static as havoc

PROCESS_QUERY_INFORMATION = havoc.PROCESS_QUERY_INFORMATION
PROCESS_VM_READ = havoc.PROCESS_VM_READ
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
PAGE_NOACCESS = 0x01
PAGE_GUARD = 0x100
MAX_ADDRESS = 0x00007FFFFFFFFFFF


def file_sha256(path):
    """按块计算文件 SHA-256。"""
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def open_process_error(pid, error_code):
    """把 OpenProcess 错误码转成面向页面的说明。"""
    message = '打开进程 ' + str(pid) + ' 失败，错误码=' + str(error_code)
    if error_code == 5:
        message += '（权限不足或目标进程受保护）；请确认页面后端已提升权限、目标仍在运行且未被保护。'
    return OSError(message)


def process_path(pid):
    """只查询目标进程的可执行文件路径。"""
    handle = havoc.kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not handle:
        raise open_process_error(pid, ctypes.get_last_error())
    try:
        return havoc.image_path(handle)
    finally:
        havoc.kernel32.CloseHandle(handle)


def find_process(process_name):
    """按映像名查找进程，返回第一个 PID。"""
    return asyncrat.find_process_id(process_name)


def open_verified_process(pid, expected_sha256):
    """只读打开进程并校验主映像摘要，返回句柄、进程身份和实际摘要。"""
    handle = havoc.kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not handle:
        raise open_process_error(pid, ctypes.get_last_error())
    try:
        image = havoc.image_path(handle)
        actual = file_sha256(image)
        if actual.lower() != expected_sha256.lower():
            raise ValueError(
                '目标进程主映像 SHA-256 与规则固定样本不一致：' + image
            )
        identity = {
            'pid': pid,
            'name': Path(image).name,
            'image': image,
            'sha256': actual,
        }
        return handle, identity
    except Exception:
        havoc.kernel32.CloseHandle(handle)
        raise


def close_handle(handle):
    if handle:
        havoc.kernel32.CloseHandle(handle)


def private_regions(handle):
    """列出可读、已提交的私有内存区域。"""
    regions = []
    address = 0
    mbi = asyncrat.MEMORY_BASIC_INFORMATION()
    while address < MAX_ADDRESS:
        queried = asyncrat.kernel32.VirtualQueryEx(
            handle,
            ctypes.c_void_p(address),
            ctypes.byref(mbi),
            ctypes.sizeof(mbi),
        )
        if not queried:
            break
        base = int(mbi.BaseAddress or 0)
        size = int(mbi.RegionSize)
        if base == 0 and size == 0:
            break
        protection = mbi.Protect & 0xFF
        readable = mbi.State == MEM_COMMIT and mbi.Type == MEM_PRIVATE
        readable = readable and (mbi.Protect & PAGE_GUARD) == 0
        readable = readable and protection not in (0, PAGE_NOACCESS)
        if readable:
            regions.append((base, size))
        next_address = base + size
        if next_address <= address:
            break
        address = next_address
    return regions


def enable_lsass_privileges():
    """尝试启用 SeDebugPrivilege；失败时由调用方报告权限问题。"""
    if not asyncrat.is_admin():
        raise PermissionError(
            '读取 lsass.exe 需要管理员或 SYSTEM 权限；当前进程未提升。'
        )
    if not asyncrat.enable_debug_privilege():
        raise PermissionError('无法启用 SeDebugPrivilege。')


def lsa_protection_values():
    """返回当前 LSA Protection 注册表值，用于错误说明。"""
    return asyncrat.read_lsa_protection()


def find_lsass():
    pid = asyncrat.find_process_id('lsass.exe')
    if pid is None:
        raise OSError('未找到 lsass.exe。')
    return pid


def open_lsass_read():
    """启用调试权限后只读打开 lsass.exe。"""
    enable_lsass_privileges()
    pid = find_lsass()
    handle = havoc.kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not handle:
        raise open_process_error(pid, ctypes.get_last_error())
    return pid, handle


def read_memory(handle, address, size):
    return havoc.read_memory(handle, address, size)


def read_u64(handle, address):
    return int.from_bytes(havoc.read_memory(handle, address, 8), 'little')


def read_u16(handle, address):
    return int.from_bytes(havoc.read_memory(handle, address, 2), 'little')


def read_u32(handle, address):
    return int.from_bytes(havoc.read_memory(handle, address, 4), 'little')


def is_user_pointer(value):
    return isinstance(value, int) and 0 < value < 0x00007FFFFFFFFFFF
