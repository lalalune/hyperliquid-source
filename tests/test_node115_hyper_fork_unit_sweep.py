"""Replay of the hyper-fork codegen-unit sweep (RE-002 #3929) against node #115, with corruption controls."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-hyper-fork-unit-sweep'
spec = importlib.util.spec_from_file_location('hyper_fork_unit_sweep', PACKET / 'census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)


class HyperForkUnitSweep(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = census.Node()
        cls.doc = json.loads((PACKET / 'census.json').read_text())
        cls.pool = (PACKET / 'bodies.bin').read_bytes()

    def test_every_body_and_its_controls(self):
        census.verify(self.node)
        self.assertEqual(len(self.doc['records']), 20)
        self.assertEqual(sum(r['bytes'] for r in self.doc['records']), 60713)

    def test_registered_windows_name_the_packet_bodies(self):
        delta = census.build_delta(self.doc['records'], hashlib.sha256(self.pool).hexdigest(), '0' * 64)
        want = {w['id']: w for w in delta['windows']}
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text())
        have = {}
        for p in ['research/byte-windows.json'] + reg['shards']:
            for w in json.loads((ROOT / p).read_text())['windows']:
                if w['id'].startswith(census.WINDOW_PREFIX):
                    have[w['id']] = w
        self.assertTrue(set(have) <= set(want))
        for k, w in have.items():
            self.assertEqual((w['start'], w['end'], w['target_body_sha256']),
                             (want[k]['start'], want[k]['end'], want[k]['target_body_sha256']))

    def test_poll_catch_rejects_a_changed_operand(self):
        r = next(x for x in self.doc['records'] if x['start'] == 0x16d05d0)
        body = bytearray(self.pool[r['source_offset']:r['source_offset'] + r['bytes']])
        target = self.node.read(r['start'], r['bytes'])
        # lea rdi, [rsp+0x10] at +0x276d; the by-value drop would load the word instead
        self.assertEqual(body[0x276d:0x2772].hex(), '488d7c2410')
        body[0x276e] = 0x8b
        self.assertFalse(census.compare(bytes(body), target, r['relocations'])['relocation_qualified'])


if __name__ == '__main__':
    unittest.main()
