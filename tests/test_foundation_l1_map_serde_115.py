"""Replay of the L1Map serde visitor packet."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-foundation-l1-map-serde-visitors'


class L1MapSerde(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('l1_map_serde_115', PACKET / 'census.py')
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        cls.doc = cls.mod.base.verify()     # bytes, extents, digests and one flipped byte per window

    def test_manifest_and_safe_source(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-l1-map-serde-visitors/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/agents.rs', 'harness/l/src/book.rs', 'harness/l/src/bridge.rs', 'harness/l/src/exch.rs', 'harness/l/src/lib.rs', 'harness/l/src/mine.rs', 'harness/l/src/oracle_hip3.rs', 'harness/l/src/records.rs', 'harness/l/src/small.rs', 'harness/l/src/spot_evm.rs', 'harness/l/src/trackers.rs', 'harness/l/src/votes.rs', 'harness/l2/Cargo.toml', 'harness/l2/src/lib.rs', 'harness/l3/Cargo.toml', 'harness/l3/src/lib.rs', 'harness/l4/Cargo.toml', 'harness/l4/src/lib.rs', 'harness/m/Cargo.toml', 'harness/m/src/lib.rs', 'harness/m/src/map.rs', 'harness/m/src/read.rs', 'harness/m2/Cargo.toml', 'harness/m2/src/lib.rs', 'harness/m2/src/map.rs', 'harness/m2/src/prealloc.rs', 'harness/m2/src/read.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'offline.log', 'plan.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        for crate in 'lm':
            self.assertIn('#![forbid(unsafe_code)]', (PACKET / f'harness/{crate}/src/lib.rs').read_text())

    def test_windows_are_l1_map_visitors(self):
        for w in self.doc['windows']:
            self.assertRegex(w['symbol'], r'^L1Map<.*> visit_(map|seq)::<')
            self.assertEqual((w['component'], w['dependency']), ('foundation', None))

    def test_body_is_rejected_at_another_function(self):
        target, pool = self.mod.base.Target(), (PACKET / 'bodies.bin').read_bytes()
        w = self.doc['windows'][0]
        size = w['end'] - w['start']
        body = pool[w['offset']:w['offset'] + size]
        other = target.read(w['end'], size)
        self.assertFalse(self.mod.base.byte_progress.compare(body, other, w['relocations'])['relocation_qualified'])

    def test_registered_rows_equal_the_packet(self):
        prefix = json.loads((PACKET / 'plan.json').read_text())['prefix']
        rows = {w['start']: w for w in self.mod.base.byte_progress.load_registry(ROOT)['windows'] if w['id'].startswith(prefix)}
        self.assertEqual(set(rows), {w['start'] for w in self.doc['windows']})
        for w in self.doc['windows']:
            live = rows[w['start']]
            orig = live
            while isinstance(orig.get('prior_candidate'), dict) and PACKET.name not in str(orig.get('evidence', '')):
                orig = orig['prior_candidate']
            self.assertEqual((live['end'], orig['source']['body_sha256']), (w['end'], w['body_sha256']))


if __name__ == '__main__':
    unittest.main()
