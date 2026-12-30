"""Verification and negative controls for RE-002-i3929-harness-small-fde-census (node #115, Refs #3929)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REL = 'research/work-items/RE-002-i3929-harness-small-fde-census'
PACKET = ROOT / REL
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

sys.path.insert(0, str(ROOT / 'tools'))
import verify_packets  # noqa: E402


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def load_census():
    spec = importlib.util.spec_from_file_location('i3929_hsf_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class HarnessSmallFdeCensus115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census()
        cls.doc = json.loads((PACKET / 'census.json').read_text())
        cls.target = (ROOT / 'artifacts/node/115/hl-node').read_bytes()

    def test_verify_and_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-harness-small-fde-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'licenses.json', 'offline.log'])
        self.assertEqual(_sha(self.target), TARGET_SHA256)
        self.mod.verify()
        entries = verify_packets.parse_manifest(PACKET / 'MANIFEST.sha256')
        names = {rel for _, rel in entries}
        for rel in ('README.md', 'census.py', 'census.json', 'bodies.bin', 'licenses.json', 'offline.log'):
            self.assertIn(rel, names)
        for digest, rel in entries:
            self.assertEqual(_sha((PACKET / rel).read_bytes()), digest, rel)

    def test_counts_match_log(self):
        d = self.doc
        self.assertEqual((d['window_count'], d['total_bytes']), (83, 1997))
        self.assertEqual((d['relocation_qualified_windows'], d['raw_equal_windows'], d['raw_equal_bytes']), (83, 0, 1640))
        log = (PACKET / 'offline.log').read_text()
        self.assertIn('VERIFIED: 83 small same-extent windows, 1,997 B, 83 relocation-qualified, 1,640 raw-equal B', log)
        self.assertIn('registered 83 windows from ' + REL, log)
        self.assertIn('overlaps_rc=0', log)
        self.assertEqual(len(d['rejected']), d['stats']['rejected_ambiguous_crate'])

    def test_records_are_small_literal_backed_dependencies(self):
        members = {b['label']: set(b['workspace_members']) for b in self.doc['builds']}
        for r in self.doc['records']:
            self.assertLess(r['end'], 0x3C04E80)
            self.assertLess(r['bytes'], 64)
            self.assertEqual(r['component'], 'foundation')
            self.assertIn(r['dependency'], ('vendored-crates', 'rust-core', 'rust-alloc', 'rust-std'))
            self.assertNotIn(r['crate'], members[r['source_build']], r['id'])
            self.assertTrue((ROOT / r['harness'] / 'Cargo.lock').is_file(), r['harness'])
            self.assertTrue(r['data_references'])
            self.assertTrue(all(rel['kind'] == 2 for rel in r['relocations']))
            self.assertGreaterEqual(r['target_copies'], 1)

    def test_literal_negative_controls(self):
        for r in self.doc['records']:
            s, e = r['start'], r['end']
            tgt = self.target[s - 0x1000:e - 0x1000]
            for ref in r['data_references']:
                blob = bytearray.fromhex(ref['bytes_hex'])
                ok, va = self.mod.target_data_ok(self.target, s, tgt, {'offset': ref['offset']}, bytes(blob))
                self.assertTrue(ok and va == ref['target_va'])
                blob[0] ^= 0x01
                ok, _ = self.mod.target_data_ok(self.target, s, tgt, {'offset': ref['offset']}, bytes(blob))
                self.assertFalse(ok, hex(s))
                moved = bytearray(tgt)
                field = int.from_bytes(moved[ref['offset']:ref['offset'] + 4], 'little', signed=True) + 1
                moved[ref['offset']:ref['offset'] + 4] = field.to_bytes(4, 'little', signed=True)
                ok, _ = self.mod.target_data_ok(self.target, s, bytes(moved), {'offset': ref['offset']},
                                                bytes.fromhex(ref['bytes_hex']))
                self.assertFalse(ok, hex(s))


if __name__ == '__main__':
    unittest.main()
