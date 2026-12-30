"""加载中心侧版本画像和扫描计划目录。"""

from __future__ import annotations

import json
from pathlib import Path

CENTER_DIR = Path(__file__).resolve().parent
DEFAULT_PROFILE_PATH = CENTER_DIR / 'version_catalog.json'
DEFAULT_PLAN_PATH = CENTER_DIR / 'plan_catalog.json'

PROFILE_SCHEMA = 'center-version-catalog/1'
PLAN_CATALOG_SCHEMA = 'center-plan-catalog/1'


def load_json(path):
    """读取 JSON 文件，统一使用 UTF-8。"""
    file_path = Path(path)
    return json.loads(file_path.read_text(encoding='utf-8'))


def load_profiles(path=DEFAULT_PROFILE_PATH):
    """读取版本画像列表。"""
    data = load_json(path)
    if data.get('schema') != PROFILE_SCHEMA:
        raise ValueError('版本画像 schema 不匹配：' + str(data.get('schema')))
    profiles = data.get('profiles')
    if not isinstance(profiles, list) or not profiles:
        raise ValueError('版本画像文件缺少 profiles。')
    seen = set()
    for profile in profiles:
        profile_id = profile.get('profile_id')
        if not profile_id:
            raise ValueError('版本画像缺少 profile_id。')
        if profile_id in seen:
            raise ValueError('版本画像 profile_id 重复：' + str(profile_id))
        seen.add(profile_id)
    return profiles


def load_plans(path=DEFAULT_PLAN_PATH):
    """读取扫描计划定义列表。"""
    data = load_json(path)
    if data.get('schema') != PLAN_CATALOG_SCHEMA:
        raise ValueError('扫描计划目录 schema 不匹配：' + str(data.get('schema')))
    plans = data.get('plans')
    if not isinstance(plans, list):
        raise ValueError('扫描计划目录缺少 plans。')
    seen = set()
    for plan in plans:
        plan_id = plan.get('plan_id')
        if not plan_id:
            raise ValueError('扫描计划缺少 plan_id。')
        if plan_id in seen:
            raise ValueError('扫描计划 plan_id 重复：' + str(plan_id))
        seen.add(plan_id)
    return plans


def profiles_by_id(profiles):
    """把版本画像列表转换为 profile_id 索引。"""
    result = {}
    for profile in profiles:
        result[profile['profile_id']] = profile
    return result


def plans_by_id(plans):
    """把扫描计划列表转换为 plan_id 索引。"""
    result = {}
    for plan in plans:
        result[plan['plan_id']] = plan
    return result
