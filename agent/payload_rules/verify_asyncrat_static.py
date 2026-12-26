"""AsyncRAT 固定样本的静态 TLS 1.0 主密钥验证工具。

AsyncRAT 使用 Windows SslStream / Schannel。Schannel 的密钥隔离会把
TLS 1.0 主密钥保存在 lsass.exe，载荷进程只保留句柄。本工具不注入、不
Hook、不修改目标，只读取 lsass.exe 的可读私有内存，寻找 5lss 结构中的
候选主密钥，再用被动抓包中的 TLS 1.0 Finished 记录做验证。

该脚本是规则验证工具，不是主机组件，运行需要管理员权限。
"""

import argparse
import ctypes
import hashlib
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import winreg
from ctypes import wintypes
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_havoc_static import read_memory
from asyncrat_tls10 import (
    ASYNC_RAT_CIPHER,
    TLS_VERSION_10,
    build_tls10_sessions,
    read_pcap_packets,
    validate_master_secret,
)

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
FIXED_SAMPLE_SHA256 = 'd5432d4d57574d70b9efd7d59f0a8de7b81b22e3e3e05fbddf43a7952745909f'
FIXED_SAMPLE_SIZE = 46080
FIVE_LSS_MAGIC = b'5lss'
FIVE_LSS_MIN_SIZE = 0x40
FIVE_LSS_MAX_SIZE = 0x200
MASTER_SECRET_SIZE = 48
PRIMARY_SECRET_OFFSET = 0x1C
APPDATA = Path(os.environ.get('APPDATA', ''))

kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.GetCurrentProcess.restype = wintypes.HANDLE
kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
kernel32.Process32FirstW.restype = wintypes.BOOL
kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
kernel32.Process32NextW.restype = wintypes.BOOL
kernel32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
kernel32.VirtualQueryEx.restype = ctypes.c_size_t
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ('dwSize', wintypes.DWORD),
        ('cntUsage', wintypes.DWORD),
        ('th32ProcessID', wintypes.DWORD),
        ('th32DefaultHeapID', ctypes.c_void_p),
        ('th32ModuleID', wintypes.DWORD),
        ('cntThreads', wintypes.DWORD),
        ('th32ParentProcessID', wintypes.DWORD),
        ('pcPriClassBase', wintypes.LONG),
        ('dwFlags', wintypes.DWORD),
        ('szExeFile', wintypes.WCHAR * 260),
    ]


class LUID(ctypes.Structure):
    _fields_ = [('LowPart', wintypes.DWORD), ('HighPart', wintypes.LONG)]


class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [('Luid', LUID), ('Attributes', wintypes.DWORD)]


class TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [('PrivilegeCount', wintypes.DWORD),
                ('Privileges', LUID_AND_ATTRIBUTES * 1)]


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ('BaseAddress', ctypes.c_void_p),
        ('AllocationBase', ctypes.c_void_p),
        ('AllocationProtect', wintypes.DWORD),
        ('PartitionId', wintypes.WORD),
        ('RegionSize', ctypes.c_size_t),
        ('State', wintypes.DWORD),
        ('Protect', wintypes.DWORD),
        ('Type', wintypes.DWORD),
    ]


class pcap_if(ctypes.Structure):
    pass


pcap_if._fields_ = [
    ('next', ctypes.POINTER(pcap_if)),
    ('name', ctypes.c_char_p),
    ('description', ctypes.c_char_p),
    ('addresses', ctypes.c_void_p),
    ('flags', wintypes.DWORD),
]


class pcap_addr(ctypes.Structure):
    pass


pcap_addr._fields_ = [
    ('next', ctypes.POINTER(pcap_addr)),
    ('addr', ctypes.c_void_p),
    ('netmask', ctypes.c_void_p),
    ('broadaddr', ctypes.c_void_p),
    ('dstaddr', ctypes.c_void_p),
]


class sockaddr_in(ctypes.Structure):
    _fields_ = [('sin_family', ctypes.c_ushort), ('sin_port', ctypes.c_ushort),
                ('sin_addr', ctypes.c_ubyte * 4), ('sin_zero', ctypes.c_ubyte * 8)]


class pcap_pkthdr(ctypes.Structure):
    _fields_ = [('ts_sec', wintypes.DWORD), ('ts_usec', wintypes.DWORD),
                ('caplen', wintypes.DWORD), ('len', wintypes.DWORD)]


class bpf_program(ctypes.Structure):
    _fields_ = [('bf_len', wintypes.DWORD), ('bf_insns', ctypes.c_void_p)]


wpcap = None


def load_wpcap():
    global wpcap
    if wpcap is None:
        wpcap = ctypes.WinDLL(r'C:\Windows\System32\wpcap.dll', use_last_error=True)
        wpcap.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.POINTER(pcap_if)), ctypes.c_char_p]
        wpcap.pcap_findalldevs.restype = ctypes.c_int
        wpcap.pcap_freealldevs.argtypes = [ctypes.POINTER(pcap_if)]
        wpcap.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int,
                                         ctypes.c_int, ctypes.c_char_p]
        wpcap.pcap_open_live.restype = ctypes.c_void_p
        wpcap.pcap_close.argtypes = [ctypes.c_void_p]
        wpcap.pcap_compile.argtypes = [ctypes.c_void_p, ctypes.POINTER(bpf_program),
                                       ctypes.c_char_p, ctypes.c_int, ctypes.c_uint]
        wpcap.pcap_compile.restype = ctypes.c_int
        wpcap.pcap_setfilter.argtypes = [ctypes.c_void_p, ctypes.POINTER(bpf_program)]
        wpcap.pcap_setfilter.restype = ctypes.c_int
        wpcap.pcap_freecode.argtypes = [ctypes.POINTER(bpf_program)]
        wpcap.pcap_next_ex.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(pcap_pkthdr)),
                                       ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte))]
        wpcap.pcap_next_ex.restype = ctypes.c_int
        wpcap.pcap_geterr.argtypes = [ctypes.c_void_p]
        wpcap.pcap_geterr.restype = ctypes.c_char_p


def is_admin():
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def enable_debug_privilege():
    advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                          ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR,
                                               ctypes.POINTER(LUID)]
    advapi32.LookupPrivilegeValueW.restype = wintypes.BOOL
    advapi32.AdjustTokenPrivileges.argtypes = [wintypes.HANDLE, wintypes.BOOL,
                                               ctypes.POINTER(TOKEN_PRIVILEGES),
                                               wintypes.DWORD, ctypes.c_void_p,
                                               ctypes.c_void_p]
    advapi32.AdjustTokenPrivileges.restype = wintypes.BOOL
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0020 | 0x0008,
                                     ctypes.byref(token)):
        return False
    try:
        privilege = TOKEN_PRIVILEGES()
        if not advapi32.LookupPrivilegeValueW(None, 'SeDebugPrivilege', ctypes.byref(privilege.Privileges[0].Luid)):
            return False
        privilege.PrivilegeCount = 1
        privilege.Privileges[0].Attributes = 0x00000002
        if not advapi32.AdjustTokenPrivileges(token, False, ctypes.byref(privilege), 0, None, None):
            return False
        return ctypes.get_last_error() == 0
    finally:
        kernel32.CloseHandle(token)


def find_process_id(process_name):
    snapshot = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
    if int(snapshot) == INVALID_HANDLE_VALUE:
        return None
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        if not kernel32.Process32FirstW(snapshot, ctypes.byref(entry)):
            return None
        while True:
            if entry.szExeFile.lower() == process_name.lower():
                return int(entry.th32ProcessID)
            if not kernel32.Process32NextW(snapshot, ctypes.byref(entry)):
                break
        return None
    finally:
        kernel32.CloseHandle(snapshot)


def local_ip_for(server_address):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((server_address, 443))
        return sock.getsockname()[0]
    finally:
        sock.close()


def read_lsa_protection():
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                             r'SYSTEM\CurrentControlSet\Control\Lsa')
    except OSError:
        return None
    values = {}
    try:
        for name in ('RunAsPPL', 'RunAsPPLBoot', 'LsaCfgFlags'):
            try:
                values[name] = winreg.QueryValueEx(key, name)[0]
            except OSError:
                values[name] = None
    finally:
        winreg.CloseKey(key)
    return values


def find_pcap_device(ip_address):
    load_wpcap()
    error_buffer = ctypes.create_string_buffer(256)
    devices = ctypes.POINTER(pcap_if)()
    if wpcap.pcap_findalldevs(ctypes.byref(devices), error_buffer) != 0:
        return None, error_buffer.value.decode(errors='replace')
    result = None
    current = devices
    while current:
        device = current.contents
        if device.name:
            address = ctypes.cast(device.addresses, ctypes.POINTER(pcap_addr))
            while address:
                address_item = address.contents
                if address_item.addr:
                    sockaddr = ctypes.cast(address_item.addr, ctypes.POINTER(sockaddr_in)).contents
                    if sockaddr.sin_family == socket.AF_INET:
                        address_text = socket.inet_ntoa(bytes(sockaddr.sin_addr))
                        if address_text == ip_address:
                            result = device.name
                            break
                address = address_item.next
        if result:
            break
        current = device.next
    wpcap.pcap_freealldevs(devices)
    return result, None


def capture_thread(handle, packets, stop_event):
    while not stop_event.is_set():
        header = ctypes.POINTER(pcap_pkthdr)()
        data = ctypes.POINTER(ctypes.c_ubyte)()
        result = wpcap.pcap_next_ex(handle, ctypes.byref(header), ctypes.byref(data))
        if result == 1:
            packets.append(ctypes.string_at(data, header.contents.caplen))
        elif result == -2:
            break
        elif result != 0:
            break


def find_tls10_sessions_from_packets(packets):
    sessions = []
    for session in build_tls10_sessions(packets):
        if session.client_random and session.server_random:
            sessions.append(session)
    return sessions


def scan_lsass_5lss(handle):
    structures = []
    seen = set()
    versions = {}
    address = 0
    max_address = 0x00007FFFFFFFFFFF
    while address < max_address:
        mbi = MEMORY_BASIC_INFORMATION()
        queried = kernel32.VirtualQueryEx(handle, ctypes.c_void_p(address),
                                          ctypes.byref(mbi), ctypes.sizeof(mbi))
        if not queried:
            break
        base = int(mbi.BaseAddress or 0)
        size = int(mbi.RegionSize)
        if base == 0 and size == 0:
            break
        protection = mbi.Protect & 0xFF
        if (mbi.State == 0x1000 and mbi.Type == 0x20000 and
                (mbi.Protect & 0x100) == 0 and protection not in (0, 1)):
            position = 0
            while position < size:
                length = min(1024 * 1024, size - position)
                chunk_address = base + position
                try:
                    chunk = read_memory(handle, chunk_address, length)
                except OSError:
                    position += length
                    continue
                search_position = 0
                while True:
                    found = chunk.find(FIVE_LSS_MAGIC, search_position)
                    if found < 0:
                        break
                    search_position = found + 1
                    structure_address = chunk_address + found - 4
                    if structure_address in seen:
                        continue
                    try:
                        raw = read_memory(handle, structure_address, 0x60)
                    except OSError:
                        continue
                    structure_size = int.from_bytes(raw[0:4], 'little')
                    if structure_size < FIVE_LSS_MIN_SIZE or structure_size > FIVE_LSS_MAX_SIZE:
                        continue
                    version = int.from_bytes(raw[8:10], 'little')
                    if version not in (0x0301, 0x0302, 0x0303):
                        continue
                    seen.add(structure_address)
                    versions[version] = versions.get(version, 0) + 1
                    structures.append({
                        'address': structure_address,
                        'size': structure_size,
                        'version': version,
                        'raw': raw,
                    })
                position += length
        if base + size <= address:
            break
        address = base + size
    return structures, versions


def candidate_matches(sessions, candidate):
    for session in sessions:
        client_ok, server_ok = validate_master_secret(session, candidate)
        if client_ok and server_ok:
            return session
    return None


def validate_candidates(structures, sessions, probe_all_offsets):
    matches = []
    tested = set()
    for structure in structures:
        raw = structure['raw']
        offsets = [PRIMARY_SECRET_OFFSET]
        if probe_all_offsets and structure['version'] == 0x0301:
            offsets = []
            maximum_offset = structure['size'] - MASTER_SECRET_SIZE
            if maximum_offset < 0:
                maximum_offset = 0
            for offset in range(0, maximum_offset + 1):
                offsets.append(offset)
        for offset in offsets:
            if offset + MASTER_SECRET_SIZE > len(raw):
                continue
            candidate = raw[offset:offset + MASTER_SECRET_SIZE]
            if candidate in tested:
                continue
            matched_session = candidate_matches(sessions, candidate)
            if matched_session is None:
                tested.add(candidate)
                continue
            matches.append({
                'structure_address': structure['address'],
                'structure_version': structure['version'],
                'secret_offset': offset,
                'client_endpoint': matched_session.client_endpoint,
                'server_endpoint': matched_session.server_endpoint,
                'client_random': matched_session.client_random.hex(),
            })
            tested.add(candidate)
    return matches, len(tested)


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def remove_registry_value():
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r'Software\Microsoft\Windows\CurrentVersion\Run', 0,
                            winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, 'AsyncRAT-payload')
    except OSError:
        pass


def remove_file(path):
    if not path.is_file():
        return
    try:
        path.unlink()
        return
    except OSError:
        pass
    command = "Remove-Item -LiteralPath '" + str(path) + "' -Force -ErrorAction SilentlyContinue"
    subprocess.run(['powershell.exe', '-NoProfile', '-Command', command], capture_output=True)


def cleanup_sample(process, validation_dir, source_sample=None):
    if process is not None:
        try:
            if process.poll() is None:
                subprocess.run(['taskkill', '/PID', str(process.pid), '/T', '/F'],
                               capture_output=True)
        except OSError:
            pass
    remove_registry_value()
    try:
        subprocess.run(['schtasks', '/delete', '/tn', 'AsyncRAT-payload', '/f'],
                       capture_output=True)
    except OSError:
        pass
    remove_file(APPDATA / 'AsyncRAT-payload.exe')
    if validation_dir is not None:
        target = validation_dir / 'AsyncRAT-payload.exe'
        if source_sample is None or target.resolve() != source_sample.resolve():
            remove_file(target)


def prepare_sample(sample_path, validation_dir):
    if not sample_path.is_file():
        raise RuntimeError('样本不存在：' + str(sample_path))
    if sha256_file(sample_path) != FIXED_SAMPLE_SHA256:
        raise RuntimeError('样本 SHA-256 与固定规则不一致。')
    target = validation_dir / 'AsyncRAT-payload.exe'
    if target.is_file():
        if sha256_file(target) == FIXED_SAMPLE_SHA256:
            return target
        try:
            target.unlink()
        except OSError:
            pass
    last_error = None
    for _ in range(3):
        try:
            shutil.copyfile(sample_path, target)
            return target
        except OSError as error:
            last_error = error
            time.sleep(1)
    if target.exists():
        try:
            target.unlink()
        except OSError:
            pass
    command = "Copy-Item -LiteralPath '" + str(sample_path) + "' -Destination '" + str(target) + "' -Force"
    subprocess.run(['powershell.exe', '-NoProfile', '-Command', command], capture_output=True)
    if not target.is_file() or sha256_file(target) != FIXED_SAMPLE_SHA256:
        raise RuntimeError('复制样本失败：' + str(last_error))
    return target


def print_scan_result(sessions, structures, versions, matches, tested_count):
    print('tls_sessions=' + str(len(sessions)))
    for index, session in enumerate(sessions):
        print('tls_session_' + str(index) + '_client=' + session.client_endpoint[0] + ':' + str(session.client_endpoint[1]))
        print('tls_session_' + str(index) + '_server=' + session.server_endpoint[0] + ':' + str(session.server_endpoint[1]))
        print('tls_session_' + str(index) + '_cipher=0x' + format(session.cipher_suite, '04x'))
        print('tls_session_' + str(index) + '_session_id=' + session.session_id.hex())
    print('five_lss_structures=' + str(len(structures)))
    print('five_lss_versions=' + repr(versions))
    print('candidates_tested=' + str(tested_count))
    print('matches=' + str(len(matches)))
    for index, match in enumerate(matches):
        print('match_' + str(index) + '_structure=0x' + format(match['structure_address'], 'x'))
        print('match_' + str(index) + '_version=0x' + format(match['structure_version'], '04x'))
        print('match_' + str(index) + '_secret_offset=0x' + format(match['secret_offset'], 'x'))
        print('match_' + str(index) + '_client_random=' + match['client_random'])


def main():
    parser = argparse.ArgumentParser(description='验证 AsyncRAT 固定样本的 Schannel TLS 1.0 主密钥静态规则。')
    parser.add_argument('--pcap', type=Path, default=None, help='已有 pcap 文件；不自动启动样本。')
    parser.add_argument('--sample', type=Path, default=Path(r'D:\myshare\AsyncClient.exe'))
    parser.add_argument('--server', default='192.168.18.130', help='AsyncRAT C2 服务端 IP。')
    parser.add_argument('--capture-ip', default=None, help='用于 Npcap 抓包的本地 IP；默认按到服务端的路由自动选择。')
    parser.add_argument('--wait-seconds', type=float, default=45.0)
    parser.add_argument('--skip-lsass', action='store_true', help='只做抓包解析，不读取 lsass。')
    args = parser.parse_args()

    if not is_admin() and not args.skip_lsass:
        print('需要管理员权限读取 lsass.exe。请从提升的 PowerShell 启动本脚本。')
        return 1
    lsass_pid = None
    if not args.skip_lsass:
        if not enable_debug_privilege():
            print('未能启用 SeDebugPrivilege；后续读取 lsass 可能失败。')
        lsass_pid = find_process_id('lsass.exe')
        if not lsass_pid:
            print('未找到 lsass.exe。')
            return 1
        probe_handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, lsass_pid)
        if not probe_handle:
            error_code = ctypes.get_last_error()
            print('无法打开 lsass.exe，错误码=' + str(error_code) + '。')
            print('若错误码为 5：当前 PowerShell 可能未提升，或主机启用了 LSA Protection / Protected Process。')
            protection = read_lsa_protection()
            if protection is not None:
                print('LSA protection registry=' + repr(protection))
            print('请使用未启用 LSA Protection 的隔离验证环境，或由管理员在测试机上按文档临时关闭后重试。')
            return 1
        kernel32.CloseHandle(probe_handle)

    sessions = []
    structures = []
    versions = {}
    process = None
    capture_handle = None
    capture_stop = threading.Event()
    capture_packets = []
    pcap_thread = None
    validation_dir = None
    try:
        if args.pcap is not None:
            sessions = find_tls10_sessions_from_packets(read_pcap_packets(args.pcap))
        else:
            load_wpcap()
            capture_ip = args.capture_ip
            if not capture_ip:
                capture_ip = local_ip_for(args.server)
            print('capture_ip=' + str(capture_ip))
            device, error = find_pcap_device(capture_ip)
            if not device:
                print('未找到包含 ' + str(capture_ip) + ' 的 Npcap 网卡：' + str(error))
                return 1
            error_buffer = ctypes.create_string_buffer(256)
            capture_handle = wpcap.pcap_open_live(device, 65535, 1, 100, error_buffer)
            if not capture_handle:
                print('打开 Npcap 网卡失败：' + error_buffer.value.decode(errors='replace'))
                return 1
            program = bpf_program()
            filter_text = ('tcp and host ' + args.server).encode('ascii')
            if wpcap.pcap_compile(capture_handle, ctypes.byref(program), filter_text, 1, 0xFFFFFFFF) != 0:
                print('编译抓包过滤器失败：' + wpcap.pcap_geterr(capture_handle).decode(errors='replace'))
                return 1
            wpcap.pcap_setfilter(capture_handle, ctypes.byref(program))
            wpcap.pcap_freecode(ctypes.byref(program))
            pcap_thread = threading.Thread(target=capture_thread,
                                           args=(capture_handle, capture_packets, capture_stop),
                                           daemon=True)
            pcap_thread.start()
            validation_dir = args.sample.parent
            sample_copy = prepare_sample(args.sample, validation_dir)
            environment = os.environ.copy()
            environment['APPDATA'] = str(validation_dir)
            process = subprocess.Popen([str(sample_copy)], cwd=str(validation_dir), env=environment,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       creationflags=0x08000000)
            started = time.time()
            while time.time() - started < args.wait_seconds:
                time.sleep(1)
                current_sessions = find_tls10_sessions_from_packets(list(capture_packets))
                if current_sessions:
                    time.sleep(1)
                    sessions = find_tls10_sessions_from_packets(list(capture_packets))
                    break
                if process.poll() is not None:
                    break
        if not sessions:
            print('未找到符合 AsyncRAT 固定版本的 TLS 1.0 会话。')
            return 2

        if args.skip_lsass:
            print('skip_lsass=1')
            print_scan_result(sessions, [], {}, [], 0)
            return 0

        lsass_pid = find_process_id('lsass.exe')
        if not lsass_pid:
            print('未找到 lsass.exe。')
            return 1
        print('lsass_pid=' + str(lsass_pid))
        handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, lsass_pid)
        if not handle:
            print('打开 lsass.exe 失败，错误码=' + str(ctypes.get_last_error()) +
                  '。若为 5，通常是权限不足、Protected Process 或 Credential Guard。')
            return 1
        try:
            structures, versions = scan_lsass_5lss(handle)
        finally:
            kernel32.CloseHandle(handle)

        matches = []
        tested_count = 0
        if structures:
            matches, tested_count = validate_candidates(structures, sessions, False)
            if not matches:
                matches, tested_count_extra = validate_candidates(structures, sessions, True)
                tested_count += tested_count_extra
        print_scan_result(sessions, structures, versions, matches, tested_count)
        if not matches:
            print('未发现可解密的 5lss 主密钥候选；请保存本输出用于调整结构偏移或确认 TLS 1.0 主密钥存储位置。')
            return 3
        return 0
    finally:
        capture_stop.set()
        if pcap_thread is not None:
            pcap_thread.join(timeout=3)
        if capture_handle:
            wpcap.pcap_close(capture_handle)
        cleanup_sample(process, validation_dir, args.sample)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        print('验证失败：' + str(error))
        sys.exit(1)
