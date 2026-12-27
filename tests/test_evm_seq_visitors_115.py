"""Replay and negative controls for RE-011-node115-evm-seq-visitors."""
import sys
import hashlib
import importlib.util
import json
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import packet_rows  # noqa: E402
PACKET = ROOT / 'research/work-items/RE-011-node115-evm-seq-visitors'


class SeqVisitors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('evm_seq_visitors_115', PACKET / 'run.py')
        cls.run_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.run_module)
        cls.census = cls.run_module.census
        cls.doc = cls.census.verify()      # bytes, extents, digests and one flipped byte per window
        cls.target = cls.census.Target()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-node115-evm-seq-visitors/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'offline.log', 'plan.json', 'run.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_error_texts_name_the_record(self):
        """Every sequence reader of a record loads that record's own text in #115."""
        plan = json.loads((PACKET / 'plan.json').read_text())
        seen = 0
        for w in self.doc['windows']:
            if '__Visitor as serde_core::de::Visitor>::visit_seq' not in w['symbol']:
                continue
            texts = set()
            for r in w['relocations']:
                at = w['start'] + r['offset']
                dest = at + 4 + struct.unpack('<i', self.target.read(at, 4))[0]
                if dest in self.target.rel:
                    size = struct.unpack('<Q', self.target.read(dest, 16)[8:])[0]
                    if 0 < size < 200:
                        texts.add(self.target.read(self.target.rel[dest], size))
            own = [r for r in plan['records'] if '::' + r['type'] + ' as ' in w['symbol']]
            self.assertEqual(len(own), 1, hex(w['start']))
            named = [x for x in texts if x.startswith(b'struct ')]
            self.assertEqual(len(named), 1, hex(w['start']))
            self.assertTrue(named[0].startswith(own[0]['names'][0].encode()), hex(w['start']))
            seen += 1
        self.assertEqual(seen, 24)

    def test_attribution_needs_the_text(self):
        plan = json.loads((PACKET / 'plan.json').read_text())
        symbol = '<<c::EvmState as serde_core::de::Deserialize>::deserialize::__Visitor as serde_core::de::Visitor>::visit_seq'
        self.assertEqual(self.run_module.attribution(symbol, plan, [b'struct EvmState with 2 elements']), ('evm', None))
        self.assertEqual(self.run_module.attribution(symbol, plan, [b'struct PerpDex with 4 elements']), (None, None))

    def test_registered_rows_equal_the_packet(self):
        rows = {w['start']: w for w in self.census.byte_progress.load_registry(ROOT)['windows']}
        for w in self.doc['windows']:
            row, = packet_rows(ROOT, [rows[w['start']]], PACKET.name)
            self.assertEqual((row['end'], row['source']['body_sha256'], row.get('dependency')),
                             (w['end'], w['body_sha256'], w['dependency']))


if __name__ == '__main__':
    unittest.main()
