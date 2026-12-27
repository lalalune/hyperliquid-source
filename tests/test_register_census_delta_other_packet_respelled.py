"""A respelled other-packet evidence path still keeps that packet's rows."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import register_census_delta


class OtherPacketRespelledTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'research').mkdir(parents=True)
        self.packet = self.root / 'packet'
        self.packet.mkdir()
        (self.packet / 'census.json').write_text('{"records": []}')
        (self.packet / 'bodies.bin').write_bytes(b'x')
        (self.packet / 'census.py').write_text(
            "WINDOW_PREFIX = 'pkt-'\n"
            'def build_delta(records, bodies_sha, census_sha):\n'
            '    return {"windows": [{"id": "pkt-a", "target": "node115",'
            ' "start": 100, "end": 200}], "evidence_sha256": {}}\n')
        self.old_root = register_census_delta.ROOT
        register_census_delta.ROOT = self.root
        self.addCleanup(setattr, register_census_delta, 'ROOT',
                        self.old_root)

    def test_respelled_other_packet_rows_are_kept(self):
        # Prefix rows of another packet are kept, but the keep check
        # matched the raw evidence spelling: './research/work-items/'
        # or 'research//work-items/' named the same other packet yet
        # read as this packet's stale rows and were deleted.
        rows = [
            {'id': 'pkt-old', 'target': 'node115', 'start': 1000,
             'end': 1100,
             'evidence': './research/work-items/other/census.json'},
            {'id': 'pkt-older', 'target': 'node115', 'start': 2000,
             'end': 2100,
             'source': {'path': 'research//work-items/other2/x.json'}},
            {'id': 'pkt-own', 'target': 'node115', 'start': 3000,
             'end': 3100,
             'evidence': './research/work-items/packet/old.json'},
        ]
        (self.root / 'research/byte-windows.json').write_text(json.dumps(
            {'windows': rows, 'shards': [], 'evidence_sha256': {}}))
        register_census_delta.register(self.packet)
        registry = json.loads(
            (self.root / 'research/byte-windows.json').read_text())
        self.assertEqual(sorted(w['id'] for w in registry['windows']),
                         ['pkt-a', 'pkt-old', 'pkt-older'])


if __name__ == '__main__':
    unittest.main()
