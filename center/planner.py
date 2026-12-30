"""把中心识别的版本候选转换为主机可执行的扫描计划包。"""

from __future__ import annotations

from .catalog import plans_by_id


def select_plans(candidates, plans, bundle_id):
    """按候选画像的 plan_ids 选择扫描计划并生成中心选择结果。

    中心保留 plan_profiles 映射；主机只接收 scope 内的 scan_plan_bundle。
    """
    plan_index = plans_by_id(plans)
    selected_plan_ids = []
    plan_profiles = {}
    unsupported = []
    selected_plan_set = set()

    for candidate in candidates:
        profile_id = candidate['profile_id']
        plan_ids = candidate.get('plan_ids', [])
        if not plan_ids:
            unsupported.append({
                'profile_id': profile_id,
                'reason': '该版本画像当前没有已验证的扫描计划',
            })
            continue
        for plan_id in plan_ids:
            if plan_id not in plan_index:
                unsupported.append({
                    'profile_id': profile_id,
                    'plan_id': plan_id,
                    'reason': '扫描计划目录中不存在该 plan_id',
                })
                continue
            if plan_id not in selected_plan_set:
                selected_plan_ids.append(plan_id)
                selected_plan_set.add(plan_id)
            if plan_id not in plan_profiles:
                plan_profiles[plan_id] = []
            plan_profiles[plan_id].append(profile_id)

    selected_plans = []
    for plan_id in selected_plan_ids:
        selected_plans.append(plan_index[plan_id])

    bundle = None
    if selected_plans:
        bundle = {
            'schema': 'scan-plan-bundle/1',
            'bundle_id': bundle_id,
            'plans': selected_plans,
        }

    supported_profiles = []
    for candidate in candidates:
        profile_id = candidate['profile_id']
        supported = False
        for profile_list in plan_profiles.values():
            if profile_id in profile_list:
                supported = True
                break
        if supported:
            supported_profiles.append(profile_id)

    if bundle is not None:
        status = 'plans_selected'
    elif unsupported:
        status = 'identified_without_plan'
    else:
        status = 'no_match'

    return {
        'schema': 'center-selection/1',
        'status': status,
        'version_candidates': candidates,
        'supported_profiles': supported_profiles,
        'unsupported_profiles': unsupported,
        'plan_profiles': plan_profiles,
        'scan_plan_bundle': bundle,
    }
