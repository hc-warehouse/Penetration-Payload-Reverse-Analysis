"""解析并校验扫描计划中的目标进程，只读取进程信息，不判断载荷版本。"""

from __future__ import annotations

import ctypes
import sys
from pathlib import Path

AGENT_ROOT = Path(__file__).resolve().parent.parent
if str(AGENT_ROOT) not in sys.path:
    sys.path.insert(0, str(AGENT_ROOT))

from key_parser import memory
from key_parser.models import ProcessIdentity
from payload_rules import verify_havoc_static as havoc


def _allowed_hashes(target):
    raw = target.get('allowed_module_sha256', [])
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        raise ValueError('allowed_module_sha256 必须是数组。')
    allowed = []
    for item in raw:
        text = str(item).strip().lower()
        if text:
            allowed.append(text)
    return allowed


def pe_architecture(path):
    """从 PE 头读取目标架构，返回 x64/x86；无法判断时返回 None。"""
    image_path = Path(path)
    with image_path.open('rb') as stream:
        dos_header = stream.read(64)
        if len(dos_header) < 64 or dos_header[:2] != b'MZ':
            return None
        pe_offset = int.from_bytes(dos_header[0x3c:0x40], 'little')
        stream.seek(pe_offset)
        pe_header = stream.read(6)
    if len(pe_header) < 6 or pe_header[:4] != b'PE\0\0':
        return None
    machine = int.from_bytes(pe_header[4:6], 'little')
    if machine == 0x8664:
        return 'x64'
    if machine == 0x14c:
        return 'x86'
    return None


def _verify_process(handle, pid, target, target_label):
    image = havoc.image_path(handle)
    actual_sha256 = memory.file_sha256(image)
    allowed = _allowed_hashes(target)
    if allowed:
        if actual_sha256.lower() not in allowed:
            raise ValueError(
                target_label + ' 进程主模块 SHA-256 与扫描计划目标条件不一致：' + image
            )
    warning = None
    if not allowed:
        warning = target_label + ' 计划未提供 allowed_module_sha256，仅按进程名/PID 校验。'

    expected_arch = target.get('architecture')
    if expected_arch:
        actual_arch = pe_architecture(image)
        if actual_arch != expected_arch:
            raise ValueError(
                target_label + ' 进程架构与扫描计划不一致：计划='
                + str(expected_arch) + '，实际=' + str(actual_arch)
            )

    identity = ProcessIdentity(
        pid=int(pid),
        name=Path(image).name,
        image=image,
        sha256=actual_sha256,
    )
    return identity, warning


def open_process_target(target, target_pid=None):
    """按计划打开普通进程目标。target_pid 只能覆盖一个明确角色。"""
    role = target.get('role')
    process_name = target.get('process_name')
    pid = target_pid
    if pid is None:
        if target.get('pid') is not None:
            pid = int(target['pid'])
        elif process_name:
            pid = memory.find_process(process_name)
        if pid is None:
            raise OSError('未找到扫描计划要求的目标进程：' + str(process_name))

    handle = havoc.kernel32.OpenProcess(
        havoc.PROCESS_QUERY_INFORMATION | havoc.PROCESS_VM_READ,
        False,
        int(pid),
    )
    if not handle:
        raise memory.open_process_error(int(pid), ctypes.get_last_error())
    try:
        identity, warning = _verify_process(handle, pid, target, role or 'payload')
    except Exception:
        havoc.kernel32.CloseHandle(handle)
        raise
    return handle, identity, warning


def open_system_target(target):
    """打开计划指定的系统进程；当前支持同机 lsass.exe。"""
    process_name = str(target.get('process_name', '')).lower()
    if process_name != 'lsass.exe':
        raise ValueError('当前系统进程目标只支持 lsass.exe：' + str(process_name))
    lsass_pid, handle = memory.open_lsass_read()
    try:
        identity, warning = _verify_process(
            handle, lsass_pid, target, 'lsass'
        )
    except Exception:
        memory.close_handle(handle)
        raise
    return handle, identity, warning


def resolve_targets(plan, target_pid=None):
    """打开计划中的所有目标，返回 role -> handle/identity。"""
    target_list = plan.get('targets', [])
    role_names = []
    process_roles = []
    for target in target_list:
        role = target.get('role')
        if not role:
            raise ValueError('扫描计划目标缺少 role。')
        if role in role_names:
            raise ValueError('扫描计划目标 role 重复：' + str(role))
        role_names.append(role)
        if target.get('kind') == 'process':
            process_roles.append(role)

    override_role = None
    if target_pid is not None:
        if 'payload' in role_names:
            override_role = 'payload'
        elif len(process_roles) == 1:
            override_role = process_roles[0]
        else:
            raise ValueError('无法确定 --pid 对应的目标角色。')

    resolved = {}
    warnings = []
    try:
        for target in target_list:
            role = target['role']
            kind = target.get('kind')
            target_pid_for_role = None
            if override_role == role:
                target_pid_for_role = int(target_pid)
            if kind == 'process':
                handle, identity, warning = open_process_target(
                    target, target_pid=target_pid_for_role
                )
            elif kind == 'system_process':
                handle, identity, warning = open_system_target(target)
            else:
                raise ValueError('不支持的目标类型：' + str(kind))
            resolved[role] = {
                'handle': handle,
                'identity': identity,
                'kind': kind,
            }
            if warning:
                warnings.append(warning)
    except Exception:
        close_targets(resolved)
        raise
    return resolved, warnings


def close_targets(targets):
    """关闭已经打开的进程句柄。"""
    for role in targets:
        handle = targets[role].get('handle')
        if handle:
            memory.close_handle(handle)
