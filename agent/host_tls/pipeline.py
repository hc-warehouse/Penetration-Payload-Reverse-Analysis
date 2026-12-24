"""宿主机 TLS 会话密钥定位：用 Frida 启动样本，记录 Schannel/BCrypt 或 Go crypto/tls 密钥地址。"""

import hashlib
import json
import shutil
import subprocess
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

import config
from .go_tls import endpoints_to_ports, inspect_go_payload, resolve_go_tls_symbols
from .models import HostTlsError, HostTlsKeyLocation, HostTlsResult

LIMITATIONS = [
    '地址是本次进程运行期间的绝对虚拟地址；ASLR 下每次启动都会变化。',
    '为完成网页验证，核验用密钥字节和 TLS 记录密文保存在结果目录的 evidence.json 中；页面不显示密钥内容，但证据文件含敏感数据，请注意保管。',
    '验证通过只证明该地址保存的密钥材料能解密本次捕获的 TLS 记录；地址在进程退出后即失效。',
    'Frida 注入可能被样本的反调试逻辑发现；未捕获记录不等于不存在 TLS 会话。',
    '只支持 64 位 Windows PE EXE；DLL 与其他入口不在此模块范围内。',
]

GO_LIMITATIONS = [
    '当前 Go TLS 引擎面向未使用 Garble 混淆的 Sliver/Go 载荷（例如 --debug 或 --skip-symbols 构建）；默认 Garble release 载荷暂不支持。',
    'Go TLS 验证当前支持 TLS 1.3 的 AES-128/256-GCM 与 ChaCha20-Poly1305；TLS 1.2 暂时不支持。',
    'HTTPS C2 轮询可能为每次请求新建 TLS 连接，一次运行可能出现多组 traffic secret；请按 label 与 client_random_hex 区分角色和连接。',
]


def _now():
    return datetime.now(UTC).isoformat()


def _sha256(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_pe(path):
    """只接受 64 位 Windows PE EXE，避免误把任意文件交给 Frida 启动。"""
    import pefile
    try:
        executable = pefile.PE(str(path), fast_load=True)
    except Exception as error:
        raise HostTlsError('无法解析 PE 文件：' + str(error)) from None
    try:
        if executable.FILE_HEADER.Machine != 0x8664:
            raise HostTlsError('只支持 x64 PE（Machine=0x8664）。')
        if executable.OPTIONAL_HEADER.Magic != 0x20b:
            raise HostTlsError('只支持 PE32+（Magic=0x20b）。')
        if executable.FILE_HEADER.Characteristics & 0x2000:
            raise HostTlsError('只支持 EXE，不支持 DLL。')
    finally:
        executable.close()


def _load_script(script_path):
    path = Path(script_path)
    if not path.is_file():
        raise HostTlsError('Frida 脚本不存在：' + str(path))
    return path.read_text(encoding='utf-8')


def _build_go_script(targets, sample_name):
    """把符号 RVA 和记录上限注入 Go TLS Hook 模板。"""
    template = _load_script(config.HOST_TLS_GO_FRIDA_SCRIPT)
    settings = {
        'moduleName': sample_name,
        'writeKeyLog': targets['writeKeyLog'],
        'connWrite': targets['connWrite'],
        'halfConnDecrypt': targets['halfConnDecrypt'],
        'maxRecords': config.HOST_TLS_GO_MAX_RECORDS,
    }
    return template.replace('__GO_TLS_CONFIG__', json.dumps(settings, ensure_ascii=True))


def _report_markdown(result):
    lines = []
    for item in result.keys:
        lines.append(item.address)
    if not lines:
        return ''
    return '\n'.join(lines) + '\n'


def run_host_tls(sample_path, *, observation_seconds=None, output_root=None):
    """在宿主机启动一个 PE64 样本，用 Frida 记录 TLS 会话密钥地址。"""
    source = Path(sample_path)
    if not source.is_file():
        raise HostTlsError('样本文件不存在：' + str(source))
    _validate_pe(source)
    if observation_seconds is None:
        observation_seconds = config.HOST_TLS_OBSERVATION_SECONDS
    try:
        observation_seconds = float(observation_seconds)
    except (TypeError, ValueError):
        raise HostTlsError('observation_seconds 必须是数字。') from None
    if observation_seconds <= 0 or observation_seconds > config.HOST_TLS_TIMEOUT_SECONDS:
        raise HostTlsError('observation_seconds 必须在 0 到 ' + str(config.HOST_TLS_TIMEOUT_SECONDS) + ' 之间。')

    # 载荷引擎识别：Go/Sliver 走 crypto/tls Hook，其余沿用 Schannel/BCrypt。
    go_info = inspect_go_payload(source)
    if go_info is not None:
        engine = 'go_tls'
        targets = resolve_go_tls_symbols(source)
        script_text = _build_go_script(targets, source.name)
        c2_urls = list(go_info.get('c2_urls') or [])
        c2_ports = endpoints_to_ports(c2_urls)
        limitations = list(LIMITATIONS)
        limitations.extend(GO_LIMITATIONS)
    else:
        engine = 'windows_schannel'
        script_text = _load_script(config.HOST_TLS_FRIDA_SCRIPT)
        c2_urls = []
        c2_ports = []
        limitations = list(LIMITATIONS)

    root = Path(output_root) if output_root is not None else Path(config.HOST_TLS_OUTPUT_ROOT)
    root.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    run_id = source.stem + '_' + stamp + '_' + uuid.uuid4().hex[:8]
    output_directory = root / run_id
    work_directory = output_directory / 'work'
    work_directory.mkdir(parents=True)

    sample_bytes = source.stat().st_size
    result = HostTlsResult(
        run_id=run_id,
        status='failed',
        error=None,
        sample_path=str(source),
        sample_name=source.name,
        sample_sha256=_sha256(source),
        sample_size=sample_bytes,
        pid=None,
        tls_detected=False,
        keys=[],
        targets=[],
        output_directory=str(output_directory),
        started_at=_now(),
        limitations=limitations,
        engine=engine,
        c2_urls=c2_urls,
        c2_ports=c2_ports,
    )
    messages = []
    lock = threading.Lock()

    try:
        executable = work_directory / source.name
        shutil.copyfile(source, executable)
        import frida

        device = frida.get_local_device()
        pid = device.spawn([str(executable)], cwd=str(work_directory), stdio='pipe')
        result.pid = pid
        session = device.attach(pid)
        script = session.create_script(script_text)

        def on_message(message, data):
            with lock:
                messages.append(message)

        script.on('message', on_message)
        script.load()
        device.resume(pid)

        deadline = time.monotonic() + observation_seconds
        while time.monotonic() < deadline:
            time.sleep(0.2)

        try:
            subprocess.run(['taskkill', '/PID', str(pid), '/T', '/F'], capture_output=True, timeout=15)
        except (OSError, subprocess.SubprocessError) as error:
            result.error = '结束样本进程失败：' + str(error)
        try:
            session.detach()
        except Exception:
            pass
        try:
            script.unload()
        except Exception:
            pass
    except Exception as error:
        if result.error is None:
            result.error = type(error).__name__ + ': ' + str(error)

    with lock:
        captured = list(messages)
    result.keys = []
    result.targets = []
    secret_by_sequence = {}
    evidence_records = []
    for message in captured:
        if message.get('type') != 'send':
            continue
        payload = message.get('payload')
        if not isinstance(payload, dict):
            continue
        if payload.get('type') == 'key':
            try:
                location = HostTlsKeyLocation(
                    sequence=int(payload.get('sequence', len(result.keys) + 1)),
                    api=str(payload.get('api', '')),
                    address=str(payload.get('address', '')),
                    size=int(payload.get('size', 0)),
                    key_object_address=payload.get('key_object_address'),
                    key_object_size=payload.get('key_object_size'),
                    blob_type=payload.get('blob_type'),
                    blob_address=payload.get('blob_address'),
                    blob_size=payload.get('blob_size'),
                    key_data_address=payload.get('key_data_address'),
                    key_data_size=payload.get('key_data_size'),
                    module=payload.get('module'),
                    module_base=payload.get('module_base'),
                    caller_address=payload.get('caller_address'),
                    call_stack_modules=list(payload.get('call_stack_modules') or []),
                    thread_id=payload.get('thread_id'),
                    captured_at=payload.get('captured_at'),
                    label=payload.get('label'),
                    client_random_hex=payload.get('client_random_hex'),
                    direction=payload.get('direction'),
                )
            except (TypeError, ValueError):
                continue
            result.keys.append(location)
            secret = payload.get('secret_hex')
            if isinstance(secret, str) and secret:
                secret_by_sequence[location.sequence] = secret
        elif payload.get('type') == 'target':
            result.targets.append(payload)
        elif payload.get('type') == 'record':
            if engine == 'go_tls':
                record = {
                    'id': int(payload.get('sequence', len(evidence_records) + 1)),
                    'api': payload.get('api'),
                    'direction': payload.get('direction'),
                    'size': payload.get('size'),
                    'record_hex': payload.get('record_hex'),
                    'captured_at': payload.get('captured_at'),
                }
                if isinstance(record.get('record_hex'), str) and record['record_hex']:
                    evidence_records.append(record)
            else:
                record = {
                    'id': int(payload.get('sequence', len(evidence_records) + 1)),
                    'api': payload.get('api'),
                    'handle': payload.get('handle'),
                    'nonce_hex': payload.get('nonce_hex'),
                    'aad_hex': payload.get('aad_hex'),
                    'tag_hex': payload.get('tag_hex'),
                    'ciphertext_hex': payload.get('ciphertext_hex'),
                    'size': payload.get('size'),
                    'captured_at': payload.get('captured_at'),
                }
                if all(record.get(field) for field in ('nonce_hex', 'aad_hex', 'tag_hex', 'ciphertext_hex')):
                    evidence_records.append(record)
    result.keys.sort(key=lambda item: item.sequence)
    evidence_records.sort(key=lambda item: item.get('id', 0))
    if not result.c2_ports and result.targets:
        # WinHTTP 目标端口也可以标识该次上传载荷的目的端口；Go 路径已从 C2 端点提取。
        target_ports = []
        for target in result.targets:
            port = target.get('port')
            if isinstance(port, int) and 0 < port < 65536 and port not in target_ports:
                target_ports.append(port)
        result.c2_ports = target_ports
    evidence_keys = []
    for position, location in enumerate(result.keys, 1):
        evidence_keys.append({
            'index': position,
            'sequence': location.sequence,
            'address': location.address,
            'api': location.api,
            'label': location.label,
            'direction': location.direction,
            'client_random_hex': location.client_random_hex,
            'secret_hex': secret_by_sequence.get(location.sequence),
        })
    result.tls_detected = len(result.keys) > 0
    if result.tls_detected and result.error is None:
        result.status = 'succeeded'
    elif result.error is None:
        if engine == 'go_tls':
            result.error = '未捕获到 Go TLS traffic secret（样本可能未完成 TLS 握手、提前退出，或 Hook 符号不匹配）。'
        else:
            result.error = '未捕获到 TLS 会话密钥导入记录（样本可能未完成 TLS 握手、提前退出，或被 Frida 检测）。'
    result.finished_at = _now()

    evidence_file = output_directory / 'evidence.json'
    evidence = {
        'schema_version': 1,
        'engine': engine,
        'run_id': run_id,
        'created_at': result.finished_at,
        'c2_urls': result.c2_urls,
        'c2_ports': result.c2_ports,
        'keys': evidence_keys,
        'records': evidence_records,
    }
    evidence_file.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    result.evidence_file = str(evidence_file)
    messages_file = output_directory / 'frida_messages.jsonl'
    with messages_file.open('w', encoding='utf-8') as stream:
        for message in captured:
            stream.write(json.dumps(message, ensure_ascii=False) + '\n')
    result.messages_file = str(messages_file)
    (output_directory / 'result.json').write_text(json.dumps(result.to_dict(), ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    (output_directory / 'report.md').write_text(_report_markdown(result), encoding='utf-8')
    shutil.rmtree(work_directory, ignore_errors=True)
    return result
