"""根据中心侧静态分析给出的 facts 匹配版本画像。

facts 是中心检测平台传给本模块的分析事实，不是主机内存读取结果。
本模块只做条件匹配，不直接解析样本，也不向主机下发版本判断代码。
"""

from __future__ import annotations


def _fact_exists(facts, name):
    if name not in facts:
        return False
    if facts[name] is None:
        return False
    return True


def _value_contains(actual, expected):
    if isinstance(actual, (list, tuple, set)):
        for item in actual:
            if item == expected:
                return True
        return False
    if isinstance(actual, str):
        return expected in actual
    return False


def condition_matches(condition, facts):
    """判断一条 field 条件是否成立。"""
    fact_name = condition.get('fact')
    if not fact_name:
        raise ValueError('检测条件缺少 fact。')
    actual = facts.get(fact_name)
    if 'exists' in condition:
        exists = _fact_exists(facts, fact_name)
        if exists != bool(condition['exists']):
            return False
    if 'eq' in condition:
        if actual != condition['eq']:
            return False
    if 'in' in condition:
        allowed = condition['in']
        if not isinstance(allowed, list):
            raise ValueError('检测条件 in 必须是数组。')
        if actual not in allowed:
            return False
    if 'contains' in condition:
        if not _value_contains(actual, condition['contains']):
            return False
    return True


def detection_matches(profile, facts):
    """按 detection.all / any / none 判断画像是否匹配。"""
    detection = profile.get('detection')
    if detection is None:
        return False
    all_conditions = detection.get('all', [])
    any_conditions = detection.get('any', [])
    none_conditions = detection.get('none', [])

    for condition in all_conditions:
        if not condition_matches(condition, facts):
            return False

    if any_conditions:
        matched = False
        for condition in any_conditions:
            if condition_matches(condition, facts):
                matched = True
                break
        if not matched:
            return False

    for condition in none_conditions:
        if condition_matches(condition, facts):
            return False
    return True


def exact_hash_matches(profile, facts):
    """判断 facts.sha256 是否命中画像的已知固定样本摘要。"""
    expected = profile.get('exact_sha256', [])
    if not isinstance(expected, list) or not expected:
        return False
    actual = facts.get('sha256')
    if not actual:
        return False
    actual_text = str(actual).lower()
    for item in expected:
        if str(item).lower() == actual_text:
            return True
    return False


def candidate_summary(profile, match_kind):
    """构造给中心平台展示的候选版本摘要。"""
    return {
        'profile_id': profile['profile_id'],
        'family': profile.get('family'),
        'version': profile.get('version'),
        'version_range': profile.get('version_range'),
        'codename': profile.get('codename'),
        'variant': profile.get('variant', {}),
        'support': profile.get('support'),
        'confidence': profile.get('confidence'),
        'plan_ids': profile.get('plan_ids', []),
        'match_kind': match_kind,
        'evidence': profile.get('evidence', []),
    }


def detect_profiles(profiles, facts):
    """匹配版本画像。

    已知固定样本摘要的优先级高于特征匹配；存在摘要命中时，只返回摘要命中
    的画像，避免固定样本同时被特征画像误报为多个版本。
    """
    if not isinstance(facts, dict):
        raise ValueError('facts 必须是 JSON 对象。')

    exact_matches = []
    for profile in profiles:
        if exact_hash_matches(profile, facts):
            exact_matches.append(profile)
    if exact_matches:
        result = []
        for profile in exact_matches:
            result.append(candidate_summary(profile, 'exact_hash'))
        return result

    feature_matches = []
    for profile in profiles:
        if detection_matches(profile, facts):
            feature_matches.append(profile)
    result = []
    for profile in feature_matches:
        result.append(candidate_summary(profile, 'features'))
    return result


def select_profiles_by_id(profiles, profile_ids):
    """按人工指定的 profile_id 生成候选，供联调或人工确认时使用。"""
    wanted = set(profile_ids)
    result = []
    seen = set()
    for profile in profiles:
        profile_id = profile['profile_id']
        if profile_id not in wanted:
            continue
        result.append(candidate_summary(profile, 'manual'))
        seen.add(profile_id)
    missing = []
    for profile_id in wanted:
        if profile_id not in seen:
            missing.append(profile_id)
    if missing:
        raise ValueError('未找到版本画像：' + ', '.join(sorted(missing)))
    return result
