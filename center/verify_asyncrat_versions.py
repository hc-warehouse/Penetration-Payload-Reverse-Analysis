"""静态验证 AsyncRAT 版本画像、配置版本和扫描计划的一致性。"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from center.catalog import load_plans, load_profiles
from center.detection import detect_profiles
from center.planner import select_plans
from center.probes.asyncrat import collect_facts


def verify_sample(path, profiles, plans):
    """校验一个样本的配置版本、画像和扫描计划目标。"""
    facts = collect_facts(path)
    candidates = detect_profiles(profiles, facts)
    result = {
        'sample': Path(path).name,
        'sha256': facts['sha256'],
        'config_version': facts['config_version'],
        'status': 'failed',
        'errors': [],
    }
    if not candidates:
        result['errors'].append('没有匹配到 AsyncRAT 版本画像')
        return result

    matching_profiles = []
    for candidate in candidates:
        if candidate['family'] != 'asyncrat':
            continue
        if candidate['version'] != facts['config_version']:
            continue
        matching_profiles.append(candidate)
    if not matching_profiles:
        result['errors'].append('画像版本与配置版本不一致')
        return result

    selection = select_plans(matching_profiles, plans, 'static-verify')
    if selection['status'] != 'plans_selected' or selection['scan_plan_bundle'] is None:
        result['errors'].append('没有选中扫描计划')
        return result

    plan = selection['scan_plan_bundle']['plans'][0]
    result['plan_id'] = plan['plan_id']
    payload_targets = []
    lsass_targets = []
    for target in plan.get('targets', []):
        if target.get('role') == 'payload':
            payload_targets.append(target)
        if target.get('role') == 'lsass':
            lsass_targets.append(target)
    if len(payload_targets) != 1 or len(lsass_targets) != 1:
        result['errors'].append('计划必须各有一个 payload 和 lsass 目标')
        return result
    payload_target = payload_targets[0]
    allowed_hashes = []
    for value in payload_target.get('allowed_module_sha256', []):
        allowed_hashes.append(str(value).lower())
    if facts['sha256'].lower() not in allowed_hashes:
        result['errors'].append('计划 payload 目标没有包含样本 SHA-256')
        return result
    if payload_target.get('architecture') != facts.get('architecture'):
        result['errors'].append('计划 payload 架构与样本不一致')
        return result

    extractors = plan.get('extractors', [])
    if len(extractors) != 1:
        result['errors'].append('计划应只有一个 lsass 主密钥提取器')
        return result
    extractor = extractors[0]
    if extractor.get('engine') != 'lsass_5lss_scan_v1':
        result['errors'].append('提取器引擎不是 lsass_5lss_scan_v1')
        return result
    if extractor.get('target') != 'lsass':
        result['errors'].append('提取器目标不是 lsass')
        return result
    scan = extractor.get('params', {}).get('scan', {})
    allowed_versions = scan.get('allowed_versions', [])
    if 0x0301 not in allowed_versions:
        result['errors'].append('allowed_versions 未包含 TLS 1.0 (0x0301)')
        return result
    if int(scan.get('master_secret_offset', -1)) != 28:
        result['errors'].append('主密钥偏移不是 0x1c')
        return result
    if int(scan.get('master_secret_length', -1)) != 48:
        result['errors'].append('主密钥长度不是 48')
        return result
    result['status'] = 'verified_static'
    result['profile_id'] = matching_profiles[0]['profile_id']
    result['payload_target_hash_matches'] = True
    return result


def main():
    sys.stdout.reconfigure(encoding='utf-8')
    parser = argparse.ArgumentParser(
        description='静态验证 AsyncRAT 多版本配置和扫描计划，不读取进程或 lsass。'
    )
    parser.add_argument('--samples', required=True, help='包含 AsyncRAT 样本的目录')
    parser.add_argument('--out', help='可选 JSON 报告路径')
    args = parser.parse_args()

    sample_dir = Path(args.samples)
    sample_paths = []
    for pattern in ('Async*.exe', 'Client*.exe'):
        for path in sample_dir.glob(pattern):
            if path not in sample_paths:
                sample_paths.append(path)
    sample_paths.sort()
    if not sample_paths:
        raise SystemExit('目录中未找到 Async*.exe 或 Client*.exe：' + str(sample_dir))

    profiles = load_profiles()
    plans = load_plans()
    results = []
    for path in sample_paths:
        try:
            results.append(verify_sample(path, profiles, plans))
        except Exception as error:
            results.append({
                'sample': path.name,
                'status': 'failed',
                'errors': [type(error).__name__ + ': ' + str(error)],
            })

    failed = 0
    for result in results:
        if result['status'] == 'failed':
            failed += 1
    report = {
        'schema': 'center-asyncrat-static-verification/1',
        'status': 'succeeded' if failed == 0 else 'failed',
        'sample_count': len(results),
        'failed_count': failed,
        'results': results,
        'limitations': [
            '本报告只做静态配置解析、版本画像和扫描计划一致性验证。',
            '不读取 lsass、不启动载荷、不验证 TLS 抓包，也不证明主机侧真实取钥成功。',
        ],
        'generated_at': datetime.now().astimezone().isoformat(timespec='seconds'),
    }
    text = json.dumps(report, ensure_ascii=False, indent=2) + '\n'
    if args.out:
        output_path = Path(args.out)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(text, encoding='utf-8')
    else:
        print(text)
    return 0 if failed == 0 else 1


if __name__ == '__main__':
    raise SystemExit(main())
