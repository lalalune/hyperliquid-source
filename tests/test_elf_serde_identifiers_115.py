import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-elf-serde-identifiers'
spec = importlib.util.spec_from_file_location('elf_serde_identifiers', PACKET / 'replay.py')
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class Identifiers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved = json.loads((PACKET / 'records.json').read_text())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()

    def test_complete_replay(self):
        self.assertEqual(self.saved, probe.census(self.saved['sources']))
        self.assertEqual(self.bodies, b''.join(bytes.fromhex(self.saved['sources'][label]['body'])
                                               for label in probe.LABELS))
        rows = self.saved['records']
        self.assertEqual(len({slot for r in rows for slot in r['slots']}), 2021)
        self.assertEqual(sum(25 - len(r['differences']) for r in rows), 5987)
        self.assertFalse({r['start'] for r in rows} & (probe.PRIOR | {0x26a1780}))

    def test_corruption(self):
        for r in self.saved['records']:
            a, p, off = r['start'], r['literal_va'], r['source_offset']
            src = self.bodies[off:off+25]
            self.assertEqual(probe.sha(src), r['source_body_sha256'])
            dst = src[:14] + (p-a-18).to_bytes(4, 'little', signed=True) + src[18:]
            self.assertEqual(probe.sha(dst), r['target_body_sha256'])
            for i in range(len(dst)):
                bad = bytearray(dst)
                bad[i] ^= 1
                with self.assertRaises(ValueError):
                    probe.place(src, bad, a, p)
            with self.assertRaises(ValueError):
                probe.place(src, dst, a, p+1)
            with self.assertRaises(ValueError):
                probe.place(src, dst[:-1], a, p)
