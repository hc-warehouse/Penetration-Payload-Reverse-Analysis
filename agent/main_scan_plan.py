"""主机侧通用 ScanPlan 入口。"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

AGENT_ROOT = Path(__file__).resolve().parent
if str(AGENT_ROOT) not in sys.path:
    sys.path.insert(0, str(AGENT_ROOT))

from scan_plan.executor import execute_document, load_document


def main():
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')
    parser = argparse.ArgumentParser(
        description='执行中心下发的只读 ScanPlan；主机会校验目标并调用引擎，不判断载荷版本。'
    )
    parser.add_argument('--plan', required=True, help='scan-plan 或 scan-plan-bundle JSON')
    parser.add_argument('--pid', type=int, default=None, help='可选目标 PID；默认按计划角色 payload 覆盖')
    parser.add_argument('--out', help='可选报告输出文件')
    args = parser.parse_args()
    try:
        document = load_document(args.plan)
        report = execute_document(document, target_pid=args.pid)
    except Exception as error:
        report = {
            'schema': 'scan-plan-result/1',
            'status': 'failed',
            'error': type(error).__name__ + ': ' + str(error),
            'plans': [],
            'warnings': [],
            'limitations': [],
        }
    if args.out:
        output_path = Path(args.out)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + '\n',
            encoding='utf-8',
        )
    else:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    if report.get('status') != 'succeeded':
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
