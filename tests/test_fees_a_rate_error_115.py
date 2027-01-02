from hashlib import sha256
import json
import sys
import struct
from pathlib import Path
import runpy
import unittest

from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from replaced_rows import unfilled  # noqa: E402


class RateErrorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = root = Path(__file__).resolve().parents[1]
        folder = root / 'research/work-items/RE-004-i3913-a-rate-error'
        cls.api = runpy.run_path(str(folder / 'verify.py'))
        cls.items = cls.api['saved']()
        cls.rec = json.loads((folder / 'records.json').read_text(encoding='utf-8'))
        with (root / 'artifacts/node/115/hl-node').open('rb') as f:
            s = ELFFile(f).get_section_by_name('.text')
            cls.bodies = {}
            for address in [cls.api['START']] + [t['start'] for t in cls.rec['uncredited_twins']]:
                f.seek(s['sh_offset'] + address - s['sh_addr'])
                cls.bodies[address] = f.read(150)

    def test_registered_primary_only(self):
        shard = self.root / 'research/byte-windows/fp-fees.json'
        window, = [unfilled(w) for w in json.loads(shard.read_text(encoding='utf-8'))['windows']
                   if w['start'] == self.api['START']]
        self.assertEqual(window['component'], 'fees')
        for key in ['start', 'end', 'target_body_sha256']:
            self.assertEqual(window[key], self.rec[key])
        # The decoder-links pass placed the forwarding shim and custom error.
        prior = window['prior_candidate']
        self.assertEqual(prior['source']['body_sha256'], self.rec['body_sha256'])
        source = window['source']
        offset = source['offset']
        placed = (self.root / source['path']).read_bytes()[offset:offset + source['length']]
        self.assertEqual(sha256(placed).hexdigest(), source['body_sha256'])
        start = window['start']
        candidate = bytearray(self.items[0][0])
        for off, _, dest in self.api['FIELDS']:
            if off in (87, 109):
                struct.pack_into('<i', candidate, off, dest - start - off - 4)
        self.assertEqual(placed, candidate)
        for off, _, dest in self.api['FIELDS']:
            if off not in (87, 109):
                struct.pack_into('<i', candidate, off, dest - start - off - 4)
        self.assertEqual(candidate, self.bodies[start])
        self.assertEqual(self.rec['raw_equal_bytes'], 131)
        for address, body in self.bodies.items():
            if address != self.api['START']:
                with self.assertRaisesRegex(ValueError, 'referent'):
                    self.api['compare'](self.items[0][0], body, self.items[0][1], address)

    def test_corruption_and_placement(self):
        body, fields = self.items[0]
        compare = self.api['compare']
        target = bytearray(self.bodies[self.api['START']])
        for i in range(len(target)):
            for bit in range(8):
                target[i] ^= 1 << bit
                with self.assertRaises(ValueError, msg=(i, bit)):
                    compare(body, target, fields)
                target[i] ^= 1 << bit
        for candidate, refs in [(body[:-1], fields), (body, fields[1:]), (target, fields)]:
            with self.assertRaises(ValueError):
                compare(candidate, target, refs)

    def test_wrong_expected_name_and_vtable(self):
        for i in (1, 7):
            b, fields = self.items[i]
            damaged = self.items.copy()
            damaged[i] = (b[:-1] + bytes([b[-1] ^ 1]), fields)
            with self.assertRaises(ValueError):
                self.api['analyze'](damaged)
