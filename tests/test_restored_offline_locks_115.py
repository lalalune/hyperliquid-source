import hashlib
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-restored-offline-locks'
spec = importlib.util.spec_from_file_location('restored_locks_vendor_115', PACKET / 'vendor.py')
vendor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vendor)


class RestoredOfflineLocks(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-restored-offline-locks/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'packages.tsv', 'vendor.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            want, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_packages_match_and_no_first_party_lock_needs_a_registry(self):
        packages, locks = vendor.verify()
        self.assertEqual(packages, 3)
        self.assertGreaterEqual(locks, 392)

    def test_changed_vendored_file_is_rejected(self):
        row = next(r for r in vendor.rows() if r['name'] == 'rustc-hash')
        files = vendor.net.read_tree(ROOT / vendor.PLACES['rustc-hash-2.1.1'] / 'rustc-hash-2.1.1')
        vendor.net.check(row, files)
        files['src/lib.rs'] += b' '
        with self.assertRaises(ValueError):
            vendor.net.check(row, files)

    def test_registry_package_in_a_lock_is_found(self):
        lock = (ROOT / 'src/node115-base/Cargo.lock').read_text()
        self.assertEqual(vendor.external(lock), [])
        lock += '\n[[package]]\nname = "x"\nversion = "1.0.0"\nsource = "registry+https://example.invalid"\n'
        self.assertEqual(vendor.external(lock), ['x 1.0.0'])

    def test_node115_base_uses_the_hash_generation_of_the_target(self):
        self.assertEqual(vendor.check_hash_version(), {'1': 0, '2': 114})
        old = vendor.MULTIPLIERS['1'].to_bytes(8, 'little')
        self.assertEqual(vendor.multipliers(b'\0' + old + old), {'1': 2, '2': 0})

    def test_trim_needs_the_expected_table(self):
        with self.assertRaises(ValueError):
            vendor.trim('[package]\nname = "tokio"\n')


if __name__ == '__main__':
    unittest.main()
