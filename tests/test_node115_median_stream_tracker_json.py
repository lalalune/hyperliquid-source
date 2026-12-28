"""Replay and controls for RE-004-node115-median-stream-tracker-json."""
import hashlib
import re
import unittest
from pathlib import Path

from test_alt_state_decoders_115 import Packet

ROOT = Path(__file__).resolve().parents[1]


class MedianStreamTrackerJson(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-004-node115-median-stream-tracker-json'

    def test_manifest_and_safe_source(self):
        # One crate at the packet root; its allocator and drop helpers need unsafe code.
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-median-stream-tracker-json/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'census.json', 'compare.py', 'plan.json', 'src/main.rs', 'src/structs.rs'])
        for line in (self.packet / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((self.packet / rel).read_bytes()).hexdigest(), digest, rel)
        for path in (self.packet / 'src').glob('*.rs'):
            self.assertIsNone(re.search(r'\b(global_asm|asm|include_bytes|naked)\b', path.read_text()), path.name)

    def test_first_party_rows_name_their_record(self):
        # The generic argument hides the symbol from the shared rule, so the node's own text is read here.
        self.assertEqual([(w['start'], w['component'], w['dependency']) for w in self.doc['windows']],
                         [(0x40d4800, 'foundation', None)])
        text = b'struct MedianStreamTracker with 3 elements'
        self.assertEqual(self.mod.Target().read(0x7c4ea6, len(text)), text)


# The imported mixin must not run again from this module.
del Packet

if __name__ == '__main__':
    unittest.main()
