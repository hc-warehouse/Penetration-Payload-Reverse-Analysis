"""宿主机 TLS 会话密钥定位入口：分析 PE 路径，或验证某个地址记录。"""

import argparse
import json
import sys

from host_tls import HostTlsError, run_host_tls
from host_tls.verify import verify_run_key


def main():
    """VS Code 可直接运行；结果 JSON 输出到 stdout，错误也保持结构化。"""
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')
    parser = argparse.ArgumentParser(description='宿主机 TLS 会话密钥定位')
    parser.add_argument('sample', nargs='?', help='待启动的 64 位 Windows PE EXE 路径')
    parser.add_argument('--seconds', type=float, default=None, help='观察秒数，默认读 config')
    parser.add_argument('--output-root', default=None, help='结果目录，默认读 config')
    parser.add_argument('--verify', default=None, metavar='RUN_ID', help='按运行编号验证某个密钥地址')
    parser.add_argument('--key-index', type=int, default=None, help='与 --verify 搭配的密钥序号（从 1 开始）')
    arguments = parser.parse_args()
    if arguments.verify is not None:
        if arguments.key_index is None:
            parser.error('--verify 需要同时提供 --key-index')
        try:
            verification = verify_run_key(arguments.verify, arguments.key_index)
        except HostTlsError as error:
            print(json.dumps({'status': 'failed', 'error': str(error)}, ensure_ascii=False))
            return 1
        print(json.dumps(verification, ensure_ascii=False, indent=2))
        return 0
    if not arguments.sample:
        parser.error('需要提供待分析的样本路径，或使用 --verify RUN_ID --key-index N')
    try:
        result = run_host_tls(arguments.sample, observation_seconds=arguments.seconds,
                              output_root=arguments.output_root)
    except HostTlsError as error:
        print(json.dumps({'status': 'failed', 'error': str(error)}, ensure_ascii=False))
        return 1
    print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    if result.status != 'succeeded':
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
