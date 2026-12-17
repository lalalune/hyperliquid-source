import json
from pathlib import Path
import runpy
import unittest

from elftools.elf.elffile import ELFFile


class ReferrerWriterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[1]
        folder = root / 'research/work-items/RE-004-i3913-a-referrer-entry'
        cls.api = runpy.run_path(str(folder / 'verify.py'))
        cls.record = json.loads((folder / 'records.json').read_text())
        cls.body = (folder / 'caller.bin').read_bytes()
        cls.fields = cls.record['relocations']
        with (root / 'artifacts/node/115/hl-node').open('rb') as f:
            section = ELFFile(f).get_section_by_name('.text')
            f.seek(section['sh_offset'] + cls.api['START'] - section['sh_addr'])
            cls.target = f.read(cls.api['SIZE'])

    def test_replay_and_qualification(self):
        self.assertFalse(self.record['credited'])
        self.assertEqual(self.api['inspect'](self.body, self.fields), self.record)
        self.assertEqual(self.record['raw_equal_bytes'], 701)
        self.assertEqual(self.record['lower_fde_candidates'], [0x2739c90])

    def test_corrupt_target_including_slots_and_literals(self):
        compare = self.api['compare']
        candidate = bytearray(self.target)
        for i in range(len(candidate)):
            for bit in range(8):
                candidate[i] ^= 1 << bit
                with self.assertRaises(ValueError, msg=(i, bit)):
                    compare(self.body, candidate, self.fields)
                candidate[i] ^= 1 << bit

    def test_no_placed_or_widened_fields(self):
        fields = self.fields
        placed = bytearray(self.body)
        i = fields[0]['offset']
        placed[i:i+4] = self.target[i:i+4]
        for body, refs in [(placed, fields), (self.body[:-1], fields),
                           (self.body, fields[1:]),
                           (self.body, [dict(fields[0], width=5)] + fields[1:]),
                           (self.body, [dict(fields[0], type=9)] + fields[1:])]:
            with self.assertRaises(ValueError):
                self.api['compare'](body, self.target, refs)
