"""Offline checks for #3926. No captured program execution."""
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-consensus-low-status-cleanup'
CHECK = runpy.run_path(str(PACKET / 'verify.py'))


class CleanupTest(unittest.TestCase):
    def setUp(self):
        self.src = json.loads((PACKET / 'records.json').read_text())['compiled']['ServerValue']

    def test_target_and_callers(self):
        CHECK['verify']()

    def test_bad_symbol_kind_or_addend(self):
        for key, value in [('symbol', '_rjem_malloc'), ('type', 4), ('addend', 0)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                a, b = self.src['relocations']
                CHECK['validate_relocations']([a, {**b, key: value}], [21, 46])

    def test_substitute_got_destination(self):
        image = object.__new__(CHECK['Image'])
        image.read = lambda *args: bytes(8)
        image.dynamic = {0x64df4a0: [(8, 0x635de30)]}
        image.check_slot(0x64df4a0, 0x635de30)
        for replacement in [(8, 0x635de31), (7, 0x635de30)]:
            image.dynamic[0x64df4a0] = [replacement]
            with self.assertRaises(ValueError):
                image.check_slot(0x64df4a0, 0x635de30)

    def test_bad_cfi(self):
        u = self.src['unwind']
        with self.assertRaises(ValueError):
            CHECK['check_unwind'](u, {**u, 'fde': u['fde'][:-2] + 'ff'})
