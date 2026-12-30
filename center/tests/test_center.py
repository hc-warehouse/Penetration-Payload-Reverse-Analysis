import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from center.catalog import load_plans, load_profiles
from center.detection import detect_profiles, select_profiles_by_id
from center.planner import select_plans

HAVOC_SHA = '7406705af7b8a0efb3622bb45df983d7ffc02e4c0589bd1fd732be58b6359cab'
SLIVER_SHA = '850604a9fac78242d1b894a9d2e88c62f7325de2f695a8b45daf93341cb4601c'
ASYNCRAT_SHA = 'd5432d4d57574d70b9efd7d59f0a8de7b81b22e3e3e05fbddf43a7952745909f'


class CenterCatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.profiles = load_profiles()
        cls.plans = load_plans()

    def test_exact_hash_detection(self):
        cases = [
            (HAVOC_SHA, 'havoc-fixture-current'),
            (SLIVER_SHA, 'sliver-fixture-current-go1.27.3'),
            (ASYNCRAT_SHA, 'asyncrat-0.5.8'),
        ]
        for sha256, profile_id in cases:
            with self.subTest(profile_id=profile_id):
                candidates = detect_profiles(self.profiles, {'sha256': sha256})
                self.assertEqual([item['profile_id'] for item in candidates], [profile_id])
                self.assertEqual(candidates[0]['match_kind'], 'exact_hash')

    def test_exact_hash_overrides_feature_candidates(self):
        facts = {
            'sha256': HAVOC_SHA,
            'family': 'havoc',
            'architecture': 'x64',
            'features': [],
        }
        candidates = detect_profiles(self.profiles, facts)
        self.assertEqual([item['profile_id'] for item in candidates], ['havoc-fixture-current'])

    def test_havoc_feature_ladder(self):
        feature_steps = [
            ('0.2', 'host_rotation'),
            ('0.3', 'service_payload'),
            ('0.4', 'transfer_socket'),
            ('0.4.1', 'socks4a'),
            ('0.5', 'socks5'),
            ('0.6', 'indirect_syscall_rewrite'),
            ('0.7', 'sleep_obfuscation_gadget'),
        ]
        features = []
        candidates = detect_profiles(self.profiles, {
            'family': 'havoc',
            'architecture': 'x64',
            'features': features,
        })
        self.assertEqual(candidates[0]['version'], '0.1')
        for version, feature in feature_steps:
            features.append(feature)
            candidates = detect_profiles(self.profiles, {
                'family': 'havoc',
                'architecture': 'x64',
                'features': features,
            })
            self.assertEqual(candidates[0]['version'], version)

    def test_sliver_feature_ladder(self):
        feature_steps = [
            ('0.0.2', 'reconnect'),
            ('0.0.3', 'gobfuscate'),
            ('0.0.5', 'http_dns_c2'),
            ('0.0.6', 'staging_egg'),
            ('1.0.0-beta', 'grpc_pivots'),
        ]
        features = []
        candidates = detect_profiles(self.profiles, {
            'family': 'sliver',
            'features': features,
        })
        self.assertEqual(candidates[0]['version'], '0.0.1')
        for version, feature in feature_steps:
            features.append(feature)
            candidates = detect_profiles(self.profiles, {
                'family': 'sliver',
                'features': features,
            })
            self.assertEqual(candidates[0]['version'], version)

    def test_asyncrat_dotnet_detection(self):
        candidates = detect_profiles(self.profiles, {
            'family': 'asyncrat',
            'dotnet_version': '0.5.8',
        })
        self.assertEqual([item['profile_id'] for item in candidates], ['asyncrat-0.5.8'])

    def test_plan_selection(self):
        candidates = detect_profiles(self.profiles, {
            'family': 'asyncrat',
            'dotnet_version': '0.5.8',
        })
        selection = select_plans(candidates, self.plans, 'test-bundle')
        self.assertEqual(selection['status'], 'plans_selected')
        self.assertEqual(selection['plan_profiles']['plan-asyncrat-fixture-current'], ['asyncrat-0.5.8'])
        self.assertEqual(selection['scan_plan_bundle']['plans'][0]['plan_id'], 'plan-asyncrat-fixture-current')

    def test_version_without_plan_is_reported(self):
        candidates = detect_profiles(self.profiles, {
            'family': 'havoc',
            'architecture': 'x64',
            'features': ['host_rotation', 'service_payload', 'transfer_socket', 'socks4a', 'socks5'],
        })
        selection = select_plans(candidates, self.plans, 'test-bundle')
        self.assertEqual(selection['status'], 'identified_without_plan')
        self.assertIsNone(selection['scan_plan_bundle'])
        self.assertEqual(selection['unsupported_profiles'][0]['profile_id'], 'havoc-0.5')

    def test_manual_profile_selection(self):
        candidates = select_profiles_by_id(self.profiles, ['havoc-fixture-current'])
        self.assertEqual(candidates[0]['match_kind'], 'manual')


if __name__ == '__main__':
    unittest.main()
