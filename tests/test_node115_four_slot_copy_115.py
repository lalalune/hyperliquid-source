import importlib.util
import sys
import types
import unittest
from pathlib import Path

# Stub ELF helpers only used by inspect(), not by model().
for _name, _attr in (("elf_index", "sections"), ("fde_extents", "eh_frame_records")):
    _mod = types.ModuleType(_name)
    setattr(_mod, _attr, lambda *a, **k: [])
    sys.modules.setdefault(_name, _mod)

_PATH = Path(__file__).resolve().parents[1] / "tools" / "node115_four_slot_copy.py"
_spec = importlib.util.spec_from_file_location("node115_four_slot_copy", _PATH)
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


class EvilAnd(int):
    def __and__(self, other):
        return 4


class HugeAnd(int):
    def __and__(self, other):
        return 1 << 70


class FourSlotCopyExactIntTest(unittest.TestCase):
    def setUp(self):
        self.slots = [bytes([i]) * 32 for i in range(8)]

    def test_plain_index_still_works(self):
        status, nxt, result = mod.model(4, self.slots)
        self.assertEqual((status, nxt), (0, 5))
        self.assertEqual(result[4], self.slots[0])
        self.assertEqual(mod.model(0, self.slots)[:2], (45, 0))
        # Native qword wrap for exact ints is preserved.
        self.assertEqual(mod.model((1 << 64) + 4, self.slots)[:2], (0, 5))

    def test_int_subclass_and_corruption_rejected(self):
        # Face value 0 must fail with 45; EvilAnd.__and__ would
        # rewrite it to 4 and perform the copy.
        with self.assertRaises(ValueError):
            mod.model(EvilAnd(0), self.slots)
        # HugeAnd.__and__ escapes the qword mask entirely.
        with self.assertRaises(ValueError):
            mod.model(HugeAnd(4), self.slots)
        with self.assertRaises(ValueError):
            mod.model(True, self.slots)


if __name__ == "__main__":
    unittest.main()
