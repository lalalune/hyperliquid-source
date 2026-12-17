import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-net-utils-offline-lock'
SPEC = importlib.util.spec_from_file_location('net_utils_vendor_115', PACKET / 'vendor.py')
vendor = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(vendor)


class NetUtilsOfflineLock115(unittest.TestCase):
    def test_vendored_tree_and_lock_have_no_external_source(self):
        packages, files, locked = vendor.verify()
        self.assertEqual((packages, files), (27, 2207))
        self.assertGreaterEqual(locked, 117)

    def test_changed_trees_and_live_dependency_trims_are_rejected(self):
        self.assertEqual(vendor.controls(), 4)

    def test_trimmed_manifests_name_no_impossible_target_dependency(self):
        for row in vendor.rows():
            if row['trimmed_manifest'] != 'yes':
                continue
            path = vendor.VENDOR / f"{row['name']}-{row['version']}" / 'Cargo.toml'
            text = path.read_text()
            for dependency in vendor.TRIM[row['name']]:
                for cfg in vendor.IMPOSSIBLE:
                    self.assertNotIn(f"[target.\"{cfg}\".dependencies.{dependency}]", text)
                    self.assertNotIn(f"[target.'{cfg}'.dependencies.{dependency}]", text)


if __name__ == '__main__':
    unittest.main()
