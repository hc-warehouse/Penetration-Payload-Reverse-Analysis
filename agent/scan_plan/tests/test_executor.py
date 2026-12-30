import json
import sys
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
AGENT_ROOT = REPO_ROOT / 'agent'
if str(AGENT_ROOT) not in sys.path:
    sys.path.insert(0, str(AGENT_ROOT))

from key_parser.models import KeyRecord, ProcessIdentity
from scan_plan import executor


def make_plan(engine='bcrypt_kdbm_scan_v1'):
    return {
        'schema': 'scan-plan/1',
        'plan_id': 'test-plan',
        'targets': [
            {
                'role': 'payload',
                'kind': 'process',
                'process_name': 'test.exe',
                'allowed_module_sha256': ['a' * 64],
            }
        ],
        'extractors': [
            {
                'id': 'test-extractor',
                'engine': engine,
                'target': 'payload',
                'params': {},
            }
        ],
    }


class ScanPlanValidationTests(unittest.TestCase):
    def test_accepts_single_plan_bundle(self):
        document = executor.normalize_document(make_plan())
        self.assertEqual(document['bundle_id'], 'single-plan')

    def test_center_plan_catalog_plans_validate(self):
        catalog_path = REPO_ROOT / 'center' / 'plan_catalog.json'
        catalog = json.loads(catalog_path.read_text(encoding='utf-8'))
        for plan in catalog['plans']:
            with self.subTest(plan_id=plan['plan_id']):
                self.assertTrue(executor.validate_plan(plan))

    def test_rejects_unknown_engine(self):
        plan = make_plan(engine='unknown_engine')
        with self.assertRaises(ValueError):
            executor.validate_plan(plan)

    def test_rejects_extractor_with_missing_target(self):
        plan = make_plan()
        plan['extractors'][0]['target'] = 'lsass'
        with self.assertRaises(ValueError):
            executor.validate_plan(plan)

    def test_rejects_duplicate_target_roles(self):
        plan = make_plan()
        plan['targets'].append(dict(plan['targets'][0]))
        with self.assertRaises(ValueError):
            executor.validate_plan(plan)

    def test_executes_with_injected_engine(self):
        plan = make_plan()
        identity = ProcessIdentity(
            pid=1234,
            name='test.exe',
            image='C:/test.exe',
            sha256='a' * 64,
        )
        resolved = {
            'payload': {
                'handle': object(),
                'identity': identity,
                'kind': 'process',
            }
        }

        def fake_engine(handle, extractor):
            record = KeyRecord(
                extractor_id=extractor['id'],
                engine=extractor['type'],
                material='test material',
                role='test-role',
                address=0x1000,
                length=16,
                value=b'0123456789abcdef',
            )
            return [record], None

        with mock.patch.object(executor, 'resolve_targets', return_value=(resolved, [])):
            with mock.patch.object(executor, 'close_targets'):
                report = executor.execute_document(
                    plan,
                    engine_handlers={'bcrypt_kdbm_scan_v1': fake_engine},
                )
        self.assertEqual(report['status'], 'succeeded')
        self.assertEqual(report['plans'][0]['keys'][0]['key_hex'], b'0123456789abcdef'.hex())

    def test_reports_empty_when_no_candidate(self):
        plan = make_plan()

        def fake_engine(handle, extractor):
            return [], None

        with mock.patch.object(executor, 'resolve_targets', return_value=({
            'payload': {
                'handle': object(),
                'identity': ProcessIdentity(
                    pid=1,
                    name='test.exe',
                    image='C:/test.exe',
                    sha256='a' * 64,
                ),
                'kind': 'process',
            }
        }, [])):
            with mock.patch.object(executor, 'close_targets'):
                report = executor.execute_plan(
                    plan,
                    engine_handlers={'bcrypt_kdbm_scan_v1': fake_engine},
                )
        self.assertEqual(report['status'], 'empty')
        self.assertEqual(report['keys'], [])


if __name__ == '__main__':
    unittest.main()
