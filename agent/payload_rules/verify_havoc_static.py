"""按固定 Havoc 静态规则验证应用层 Key/IV。

这个脚本是规则验证工具，不是主机组件。它只调用只读进程内存接口，
不启动、不注入、不 Hook、不修改目标进程。验证结果只输出布尔值、
指针和长度，不输出 Key/IV 明文或主机元数据。
"""

import argparse
import ctypes
import hashlib
import json
import time
from ctypes import wintypes
from pathlib import Path

from Crypto.Cipher import AES

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
STABLE_POINTER_LIMIT = 0x0000800000000000

kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
psapi = ctypes.WinDLL('psapi', use_last_error=True)

kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.ReadProcessMemory.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
kernel32.ReadProcessMemory.restype = wintypes.BOOL
kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
]
kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
psapi.EnumProcessModules.argtypes = [
    wintypes.HANDLE, ctypes.POINTER(ctypes.c_void_p), wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
psapi.EnumProcessModules.restype = wintypes.BOOL


def read_memory(handle, address, size):
    buffer = ctypes.create_string_buffer(size)
    read = ctypes.c_size_t(0)
    if not kernel32.ReadProcessMemory(
        handle, ctypes.c_void_p(address), buffer, size, ctypes.byref(read)
    ):
        raise OSError('ReadProcessMemory failed: ' + str(ctypes.get_last_error()))
    if read.value != size:
        raise OSError('short read: ' + str(read.value))
    return buffer.raw


def read_u64(handle, address):
    return int.from_bytes(read_memory(handle, address, 8), 'little')


def read_u32(handle, address):
    return int.from_bytes(read_memory(handle, address, 4), 'little')


def image_path(handle):
    size = wintypes.DWORD(32768)
    buffer = ctypes.create_unicode_buffer(size.value)
    if not kernel32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)):
        raise OSError('QueryFullProcessImageNameW failed')
    return buffer.value


def main_module_base(handle):
    modules = (ctypes.c_void_p * 1024)()
    needed = wintypes.DWORD(0)
    if not psapi.EnumProcessModules(
        handle, modules, ctypes.sizeof(modules), ctypes.byref(needed)
    ):
        raise OSError('EnumProcessModules failed')
    return int(modules[0])


def file_sha256(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def resolve_address(spec, state, module_base):
    base_name = spec['base']
    if base_name == 'module':
        base_address = module_base
    else:
        if base_name not in state:
            raise KeyError('missing pointer: ' + base_name)
        base_address = state[base_name]
        if not isinstance(base_address, int) or not base_address:
            raise ValueError('empty pointer: ' + base_name)
    return base_address + int(spec.get('rva', 0)) + int(spec.get('offset', 0))


def run_steps(handle, steps, state, module_base):
    for step in steps:
        address = resolve_address(step['address'], state, module_base)
        operation = step['op']
        try:
            if operation == 'read_u64':
                state[step['store']] = read_u64(handle, address)
            elif operation == 'read_bytes':
                state[step['store']] = read_memory(handle, address, int(step['length']))
            else:
                raise ValueError('unsupported step op: ' + operation)
        except OSError as error:
            raise OSError(
                step['store'] + ' read failed at ' + hex(address) + ': ' + str(error)
            ) from error


def is_user_pointer(value):
    return isinstance(value, int) and 0 < value < STABLE_POINTER_LIMIT


def validate_metadata(handle, extractor, state):
    metadata_rule = extractor['validation']['metadata_package']
    validation_state = dict(state)
    run_steps(handle, metadata_rule['steps'], validation_state, state['module_base'])
    package = validation_state.get('package', 0)
    package_buffer = validation_state.get('package_buffer', 0)
    package_length = validation_state.get('package_length', 0)
    if not is_user_pointer(package) or not package_buffer or not package_length:
        return False, False, False, 'metadata package is not ready'
    if package_length < metadata_rule['buffer_ciphertext_offset'] or package_length > 1024 * 1024:
        return False, False, False, 'metadata package length invalid'

    try:
        buffer = read_memory(handle, package_buffer, int(package_length))
    except OSError as error:
        raise OSError(
            'package_buffer read failed at ' + hex(package_buffer) + ': ' + str(error)
        ) from error
    key = state['aes_key']
    iv = state['aes_iv']
    key_matches = buffer[metadata_rule['buffer_key_offset']:metadata_rule['buffer_key_offset'] + len(key)] == key
    iv_matches = buffer[metadata_rule['buffer_iv_offset']:metadata_rule['buffer_iv_offset'] + len(iv)] == iv

    agent_offset = metadata_rule['header_agent_id_offset']
    agent_length = metadata_rule['agent_id_length']
    header_agent_id = buffer[agent_offset:agent_offset + agent_length]
    ciphertext_offset = metadata_rule['buffer_ciphertext_offset']
    agent_id_matches = buffer[ciphertext_offset:ciphertext_offset + agent_length] == header_agent_id

    if not agent_id_matches:
        cipher = AES.new(key, AES.MODE_CTR, nonce=b'', initial_value=iv)
        plaintext = cipher.decrypt(buffer[ciphertext_offset:])
        agent_id_matches = plaintext[:agent_length] == header_agent_id

    return key_matches, iv_matches, agent_id_matches, None


def verify(rule_path, pid):
    rule = json.loads(rule_path.read_text(encoding='utf-8'))
    extractor = None
    for item in rule['extractors']:
        if item['id'] == 'app-aes-key-iv':
            extractor = item
            break
    if extractor is None:
        raise ValueError('app-aes-key-iv extractor missing')

    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        raise OSError('OpenProcess failed: ' + str(ctypes.get_last_error()))
    try:
        path = image_path(handle)
        actual_hash = file_sha256(path)
        expected_hash = rule['fixed_build']['sha256']
        if actual_hash != expected_hash:
            print('image_sha256_match=False')
            print('image=' + path)
            return 2

        module_base = main_module_base(handle)
        print('image_sha256_match=True')
        print('module_base=' + hex(module_base))

        last_error = None
        deadline = time.time() + 10
        while time.time() < deadline:
            state = {'module_base': module_base}
            try:
                run_steps(handle, extractor['steps'], state, module_base)
                if not is_user_pointer(state.get('instance')):
                    raise ValueError('instance pointer is not ready')
                if not is_user_pointer(state.get('key_pointer')):
                    raise ValueError('key pointer is not ready')
                if not is_user_pointer(state.get('iv_pointer')):
                    raise ValueError('iv pointer is not ready')
                if len(state['aes_key']) != 32 or len(state['aes_iv']) != 16:
                    raise ValueError('key/iv length unexpected')
                if not any(state['aes_key']) or not any(state['aes_iv']):
                    raise ValueError('key/iv is all zero')

                key_matches, iv_matches, agent_matches, metadata_error = validate_metadata(
                    handle, extractor, state
                )
                if metadata_error:
                    raise RuntimeError(metadata_error)
                if not (key_matches and iv_matches and agent_matches):
                    raise RuntimeError('metadata validation did not match')

                print('instance_pointer=' + hex(state['instance']))
                print('key_pointer=' + hex(state['key_pointer']))
                print('iv_pointer=' + hex(state['iv_pointer']))
                print('key_length=' + str(len(state['aes_key'])))
                print('iv_length=' + str(len(state['aes_iv'])))
                print('key_matches_metadata=True')
                print('iv_matches_metadata=True')
                print('metadata_agent_id_match=True')
                print('result=verified')
                return 0
            except (OSError, KeyError, ValueError, RuntimeError) as error:
                last_error = error
                time.sleep(0.2)

        print('result=failed')
        print('error=' + str(last_error))
        return 1
    finally:
        kernel32.CloseHandle(handle)


def main():
    parser = argparse.ArgumentParser(description='按固定 Havoc 静态规则只读验证 Key/IV')
    parser.add_argument('--pid', required=True, type=int, help='目标 Havoc 进程 PID')
    parser.add_argument(
        '--rule',
        default=str(Path(__file__).with_name('havoc_static_rules.json')),
        help='静态规则 JSON 路径',
    )
    args = parser.parse_args()
    return verify(Path(args.rule), args.pid)


if __name__ == '__main__':
    raise SystemExit(main())
