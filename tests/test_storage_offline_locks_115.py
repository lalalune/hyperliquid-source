import importlib.util
from pathlib import Path
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-node115-storage-offline-locks'
SPEC = importlib.util.spec_from_file_location('storage_vendor_115', PACKET / 'vendor.py')
vendor = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(vendor)


class StorageOfflineLocks115(unittest.TestCase):
    def test_vendored_trees_match_and_locks_have_no_external_source(self):
        self.assertEqual(vendor.verify(), (96, 6114))

    def test_changed_trees_and_live_dependency_trims_are_rejected(self):
        self.assertEqual(vendor.controls(), 5)

    def test_trimmed_manifests_do_not_name_removed_packages(self):
        for label, removed in vendor.TRIM.items():
            doc = tomllib.loads((vendor.VENDOR / label / 'Cargo.toml').read_text())
            kept = {spec.get('package', key) for _, key, spec in vendor.dependency_tables(doc)}
            self.assertFalse(kept & removed, label)


if __name__ == '__main__':
    unittest.main()
