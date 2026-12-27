"""Replay and negative controls for RE-011-i3917-alloy-logdata-rmp."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-i3917-alloy-logdata-rmp'


class LogDataWriters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('logdata_rmp_115', PACKET / 'run.py')
        cls.run_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.run_module)
        cls.census = cls.run_module.census
        cls.doc = cls.census.verify()      # bytes, extents, digests and one flipped byte per window
        cls.plan = json.loads((PACKET / 'plan.json').read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3917-alloy-logdata-rmp/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/evm.rs', 'harness/l/src/fill0.rs', 'harness/l/src/fill1.rs', 'harness/l/src/fill2.rs', 'harness/l/src/fill3.rs', 'harness/l/src/lib.rs', 'harness/w/Cargo.toml', 'harness/w/src/lib.rs', 'offline.log', 'plan.json', 'run.py', 'withdrawn.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_totals(self):
        got = sorted((w['start'], w['end'] - w['start'], w['raw_equal_bytes']) for w in self.doc['windows'])
        self.assertEqual(got, [(0x530c830, 414, 376), (0x5ae4880, 283, 256), (0x5ae49a0, 350, 327)])
        for w in self.doc['windows']:
            self.assertEqual((w['component'], w['dependency']), ('foundation', 'vendored-crates'))

    def test_symbols(self):
        sym = dict((w['start'], w['symbol']) for w in self.doc['windows'])
        self.assertIn('alloy_primitives::log::LogData as serde_core::ser::Serialize', sym[0x5ae4880])
        self.assertIn('FallibleWriter', sym[0x5ae4880])
        self.assertIn('Serializer<alloc::vec::Vec<u8>>', sym[0x5ae49a0])
        self.assertIn('serialize_entry::<str, alloy_primitives::bytes_::Bytes>', sym[0x530c830])
        for s in sym.values():
            self.assertNotRegex(s, self.plan['stand_ins'])

    def test_harness_uses_alloy_log(self):
        src = (PACKET / 'harness/l/src/evm.rs').read_text()
        self.assertIn('pub use alloy_primitives::Log;', src)
        self.assertNotIn('pub struct Log ', src)

    def test_registered_rows_equal_the_packet(self):
        rows = dict((w['start'], w) for w in self.census.byte_progress.load_registry(ROOT)['windows'])
        gone = set(int(x['start'], 16) for x in json.loads((PACKET / 'withdrawn.json').read_text()))
        for w in self.doc['windows']:
            if w['start'] in gone:
                self.assertFalse(rows[w['start']]['id'].startswith(self.plan['prefix']))
                continue
            row = rows[w['start']]
            self.assertTrue(row['id'].startswith(self.plan['prefix']))
            self.assertEqual((row['end'], row['source']['body_sha256'], row.get('dependency'), row['component']),
                             (w['end'], w['body_sha256'], w['dependency'], w['component']))


if __name__ == '__main__':
    unittest.main()
