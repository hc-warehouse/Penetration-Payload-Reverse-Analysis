"""按静态规则包从只读内存解析密钥的测试入口。"""

import argparse
import json
import sys
from pathlib import Path

AGENT_ROOT = Path(__file__).resolve().parent
if str(AGENT_ROOT) not in sys.path:
    sys.path.insert(0, str(AGENT_ROOT))

from key_parser.pipeline import scan_rule


def main():
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')
    parser = argparse.ArgumentParser(description='按规则包只读解析目标进程中的密钥材料')
    parser.add_argument('--rule', required=True, help='现有 static_rules.json 规则包路径')
    parser.add_argument('--pid', type=int, default=None, help='可选目标 PID；AsyncRAT 为载荷进程 PID')
    args = parser.parse_args()
    try:
        report = scan_rule(Path(args.rule), target_pid=args.pid)
    except Exception as error:
        report = {
            'status': 'failed',
            'error': type(error).__name__ + ': ' + str(error),
            'targets': [],
            'warnings': [],
            'limitations': [],
        }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if report.get('status') != 'succeeded':
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
