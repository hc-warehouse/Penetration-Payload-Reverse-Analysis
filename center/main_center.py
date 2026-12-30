"""中心侧入口：读取版本识别 facts 或人工 profile，输出扫描计划包。"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from center.catalog import DEFAULT_PLAN_PATH, DEFAULT_PROFILE_PATH, load_json, load_plans, load_profiles
from center.detection import detect_profiles, select_profiles_by_id
from center.planner import select_plans


def write_json(path, data):
    """写出 JSON，供下一环节或人工检查。"""
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + '\n',
        encoding='utf-8',
    )


def build_parser():
    parser = argparse.ArgumentParser(
        description='根据中心版本识别 facts 选择主机 ScanPlan；不执行内存扫描。'
    )
    parser.add_argument('--facts', help='中心静态分析给出的 facts JSON 文件')
    parser.add_argument('--profile', action='append', help='人工指定版本画像，可重复')
    parser.add_argument('--catalog', default=str(DEFAULT_PROFILE_PATH), help='版本画像文件')
    parser.add_argument('--plans', default=str(DEFAULT_PLAN_PATH), help='扫描计划目录文件')
    parser.add_argument('--bundle-out', help='把选中的扫描计划包单独写出')
    parser.add_argument('--out', help='把完整中心选择结果写出；不指定则打印到标准输出')
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    if not args.facts and not args.profile:
        parser.error('至少需要 --facts 或 --profile。')
    if args.facts and args.profile:
        parser.error('--facts 与 --profile 只能二选一。')

    profiles = load_profiles(args.catalog)
    plans = load_plans(args.plans)

    facts = None
    if args.facts:
        facts = load_json(args.facts)
        candidates = detect_profiles(profiles, facts)
    else:
        candidates = select_profiles_by_id(profiles, args.profile)

    bundle_id = 'center-bundle-' + datetime.now().astimezone().strftime('%Y%m%dT%H%M%S')
    selection = select_plans(candidates, plans, bundle_id)

    input_summary = {'mode': 'facts' if facts is not None else 'profile'}
    if facts is not None:
        input_summary['facts'] = facts
    else:
        input_summary['profiles'] = args.profile
    selection['input'] = input_summary

    if args.bundle_out and selection.get('scan_plan_bundle') is not None:
        write_json(args.bundle_out, selection['scan_plan_bundle'])

    if args.out:
        write_json(args.out, selection)
    else:
        print(json.dumps(selection, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
