"""执行中心下发的 ScanPlan 包，返回候选密钥和位置。

主机侧只校验目标身份、调用引擎、返回结果；版本判断和最终验证由中心完成。
"""

from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path

AGENT_ROOT = Path(__file__).resolve().parent.parent
if str(AGENT_ROOT) not in sys.path:
    sys.path.insert(0, str(AGENT_ROOT))

from scan_plan import engines
from scan_plan.targets import close_targets, resolve_targets


def load_document(path):
    """读取单计划或计划包 JSON。"""
    file_path = Path(path)
    return json.loads(file_path.read_text(encoding='utf-8'))


def normalize_document(document):
    """把单计划或计划包统一成计划包结构。"""
    if not isinstance(document, dict):
        raise ValueError('扫描计划文件根节点必须是 JSON 对象。')
    schema = document.get('schema')
    if schema == 'scan-plan/1':
        return {
            'schema': 'scan-plan-bundle/1',
            'bundle_id': 'single-plan',
            'plans': [document],
        }
    if schema == 'scan-plan-bundle/1':
        plans = document.get('plans')
        if not isinstance(plans, list):
            raise ValueError('扫描计划包缺少 plans。')
        return document
    raise ValueError('不支持的扫描计划 schema：' + str(schema))


def validate_plan(plan):
    """校验计划结构、目标角色和引擎名。"""
    if not isinstance(plan, dict):
        raise ValueError('计划必须是 JSON 对象。')
    if plan.get('schema') != 'scan-plan/1':
        raise ValueError('计划 schema 不匹配：' + str(plan.get('schema')))
    if not plan.get('plan_id'):
        raise ValueError('计划缺少 plan_id。')
    targets = plan.get('targets')
    extractors = plan.get('extractors')
    if not isinstance(targets, list) or not targets:
        raise ValueError('计划缺少 targets。')
    if not isinstance(extractors, list) or not extractors:
        raise ValueError('计划缺少 extractors。')

    roles = set()
    for target in targets:
        role = target.get('role')
        if not role:
            raise ValueError('计划 target 缺少 role。')
        if role in roles:
            raise ValueError('计划 target role 重复：' + str(role))
        roles.add(role)
        kind = target.get('kind')
        if kind not in ('process', 'system_process'):
            raise ValueError('不支持的目标类型：' + str(kind))

    extractor_ids = set()
    for extractor in extractors:
        extractor_id = extractor.get('id')
        if not extractor_id:
            raise ValueError('计划 extractor 缺少 id。')
        if extractor_id in extractor_ids:
            raise ValueError('计划 extractor id 重复：' + str(extractor_id))
        extractor_ids.add(extractor_id)
        target_role = extractor.get('target')
        if target_role not in roles:
            raise ValueError('extractor 指向不存在的目标角色：' + str(target_role))
        engine = extractor.get('engine')
        if engine not in engines.ENGINE_HANDLERS:
            raise ValueError('主机不支持的引擎：' + str(engine))
        if extractor.get('params') is not None:
            if not isinstance(extractor.get('params'), dict):
                raise ValueError('extractor.params 必须是对象：' + str(extractor_id))
    return True


def _extractor_result(extractor, records, error=None, metadata=None):
    result = {
        'extractor_id': extractor.get('id'),
        'engine': extractor.get('engine'),
        'target': extractor.get('target'),
        'status': 'succeeded',
        'key_count': len(records),
        'error': None,
    }
    if error is not None:
        result['status'] = 'failed'
        result['key_count'] = 0
        result['error'] = type(error).__name__ + ': ' + str(error)
    elif len(records) == 0:
        result['status'] = 'empty'
    if metadata:
        result['metadata'] = metadata
    return result


def execute_plan(plan, target_pid=None, engine_handlers=None):
    """执行一个 ScanPlan，返回该计划的结果。"""
    validate_plan(plan)
    if engine_handlers is None:
        engine_handlers = engines.ENGINE_HANDLERS

    report = {
        'plan_id': plan['plan_id'],
        'status': 'failed',
        'error': None,
        'target_identities': {},
        'extractor_results': [],
        'keys': [],
        'warnings': [],
    }

    resolved_targets = None
    try:
        resolved_targets, target_warnings = resolve_targets(plan, target_pid=target_pid)
    except Exception as error:
        report['error'] = type(error).__name__ + ': ' + str(error)
        return report

    for warning in target_warnings:
        report['warnings'].append(warning)

    try:
        for role in resolved_targets:
            report['target_identities'][role] = resolved_targets[role]['identity'].to_dict()

        for extractor in plan['extractors']:
            target_role = extractor.get('target')
            handle = resolved_targets[target_role]['handle']
            engine_name = extractor.get('engine')
            handler = engine_handlers[engine_name]
            engine_spec = engines.make_engine_spec(extractor)
            try:
                records, metadata = handler(handle, engine_spec)
            except Exception as error:
                result = _extractor_result(extractor, [], error)
                report['extractor_results'].append(result)
                report['warnings'].append(
                    '提取器 ' + str(extractor.get('id')) + ' 失败：'
                    + type(error).__name__ + ': ' + str(error)
                )
                continue
            result = _extractor_result(extractor, records, metadata=metadata)
            report['extractor_results'].append(result)
            if len(records) == 0:
                report['warnings'].append(
                    '提取器 ' + str(extractor.get('id')) + ' 未找到密钥候选。'
                )
            for record in records:
                report['keys'].append(record.to_dict())
    finally:
        if resolved_targets is not None:
            close_targets(resolved_targets)

    if len(report['keys']) > 0:
        report['status'] = 'succeeded'
        report['error'] = None
    else:
        failed_extractors = 0
        for item in report['extractor_results']:
            if item['status'] == 'failed':
                failed_extractors += 1
        if failed_extractors > 0:
            report['status'] = 'failed'
            report['error'] = '扫描计划执行完成，但存在失败的目标读取或提取器操作。'
        else:
            report['status'] = 'empty'
            report['error'] = '扫描计划执行完成，但未找到密钥候选。'
    return report


def execute_document(document, target_pid=None, engine_handlers=None):
    """执行单计划或计划包并汇总结果。"""
    bundle = normalize_document(document)
    plans = bundle.get('plans', [])
    plan_ids = set()
    reports = []
    warnings = []
    for plan in plans:
        validate_plan(plan)
        plan_id = plan['plan_id']
        if plan_id in plan_ids:
            raise ValueError('扫描计划包内 plan_id 重复：' + str(plan_id))
        plan_ids.add(plan_id)
        report = execute_plan(plan, target_pid=target_pid, engine_handlers=engine_handlers)
        reports.append(report)
        for warning in report.get('warnings', []):
            warnings.append('[' + str(plan_id) + '] ' + warning)

    total_keys = 0
    for report in reports:
        total_keys += len(report.get('keys', []))
    if total_keys > 0:
        status = 'succeeded'
        error = None
    else:
        all_failed = True
        for report in reports:
            if report.get('status') != 'failed':
                all_failed = False
                break
        if all_failed:
            status = 'failed'
            error = '所有扫描计划都失败，未获得密钥候选。'
        else:
            status = 'failed'
            error = '扫描计划包执行完成，但未找到密钥候选。'

    result = {
        'schema': 'scan-plan-result/1',
        'status': status,
        'error': error,
        'bundle_id': bundle.get('bundle_id'),
        'plans': reports,
        'warnings': warnings,
        'limitations': [
            '主机侧只执行中心下发的只读扫描计划，不判断载荷版本。',
            '主机侧只返回候选密钥和位置，不进行 TLS/应用层流量验证。',
            '主机侧不启动样本、不使用 Frida/Hook/注入，也不修改目标进程。',
        ],
        'generated_at': datetime.now().astimezone().isoformat(timespec='seconds'),
    }
    return result
