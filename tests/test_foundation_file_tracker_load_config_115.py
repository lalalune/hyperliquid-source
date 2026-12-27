"""RE-015 (issue 3909): node 115 base file_mod_time_tracker constructor 0x57d25e0, relocation-qualified rebuild."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-015-node115-file-tracker-load-config'
SPEC = importlib.util.spec_from_file_location('re015_file_tracker_load_config_verify', PACKET / 'verify.py')
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class FileTrackerLoadConfigTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PACKET / 'records.json').read_text())

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'functions.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/base/Cargo.toml', 'harness/base/src/build_mode.rs', 'harness/base/src/file_mod_time_tracker.rs', 'harness/base/src/file_reader.rs', 'harness/base/src/lib.rs', 'harness/base/src/time.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'verify.py'})
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            want, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce(self):
        self.assertEqual(verify.analyze(), self.rec)

    def test_relocation_qualified(self):
        f, = self.rec['functions']
        self.assertEqual((f['start'], f['end'], f['size'], f['raw_equal_bytes'], f['relocation_qualified']),
                         ('0x57d25e0', '0x57d27c8', 488, 450, True))
        self.assertEqual(len(f['relocations']), 13)

    def test_only_callees_differ(self):
        f, = self.rec['functions']
        for o in f['operands']:
            if not o['equal']:
                self.assertIn(o['kind'], {'function', 'GOT'}, o['field'])
        self.assertEqual(sum(o['equal'] for o in f['operands']), 8)

    def test_corrupted_body_is_rejected(self):
        f, = self.rec['functions']
        ours = bytearray((PACKET / 'ours.bin').read_bytes())
        node = verify.Elf((ROOT / verify.NODE).read_bytes()).read(int(f['start'], 16), f['size'])
        ours[30] ^= 1
        self.assertFalse(verify.byte_progress.compare(bytes(ours), node, f['relocations'])['relocation_qualified'])

    def test_registered_once(self):
        f, = self.rec['functions']
        rows = [w for p in sorted((ROOT / 'research/byte-windows').glob('*.json'))
                for w in json.loads(p.read_text())['windows'] if w['start'] == int(f['start'], 16)]
        self.assertEqual(len(rows), 1)
        w, = rows
        self.assertEqual((w['end'], w['component'], w['target_body_sha256']), (int(f['end'], 16), 'foundation', f['node_sha256']))
        self.assertEqual(w['source']['body_sha256'], f['ours_sha256'])


if __name__ == '__main__':
    unittest.main()
