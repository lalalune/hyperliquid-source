import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
for _name, _attr in (("elf_index", "sections"),
                     ("fde_extents", "eh_frame_records")):
    if _name not in sys.modules:
        _mod = types.ModuleType(_name)
        setattr(_mod, _attr, lambda *a, **k: None)
        sys.modules[_name] = _mod

import record_write_caller_115 as m


class _I(int):
    def __and__(self, other):
        return 0
    def __or__(self, other):
        return 0
    def __rshift__(self, other):
        return 0


class ExactIntOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (True, _I(5), "5", 5.0, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m._code(m.Status(code=value))
            with self.assertRaises(ValueError, msg=repr(value)):
                m._bump_tag({"count8": value})
            with self.assertRaises(ValueError, msg=repr(value)):
                m.status_build(value, None)
        for value in (True, False, _I(5), 0.0, 1.5):
            with self.assertRaises(ValueError, msg=repr(value)):
                m._nonnull(value)

    def test_well_formed_preserved(self):
        self.assertEqual(m._code(m.Status(code=0x10D)), 0x0D)
        owner = {"count8": (1 << 64) - 1}
        m._bump_tag(owner)
        self.assertEqual(owner["count8"], 0)
        self.assertEqual(m.status_build(5, "x").code, 5)
        self.assertFalse(m._nonnull(None))
        self.assertFalse(m._nonnull(1 << 64))
        self.assertTrue(m._nonnull(5))
        self.assertTrue(m._nonnull("token"))


if __name__ == "__main__":
    unittest.main()
