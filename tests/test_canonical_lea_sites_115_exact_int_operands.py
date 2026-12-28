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

import canonical_lea_sites_115 as m


class _I(int):
    def __and__(self, other):
        return 0
    def __or__(self, other):
        return 0
    def __rshift__(self, other):
        return 0


class ExactIntOperands(unittest.TestCase):
    def test_malformed_refused(self):
        gate = {"b270": 0, "b271": 3, "x438": 1,
                "x1068": 0x100, "x1060": 0, "b10e0": 0}
        for value in (True, _I(5), "5", 5.0, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.site_a_sum([value])
            with self.assertRaises(ValueError, msg=repr(value)):
                m.site_b_gate(dict(gate, b271=value))
            with self.assertRaises(ValueError, msg=repr(value)):
                m.site_c_prologue({"c88": value, "d18": 1, "d20": 1})
            with self.assertRaises(ValueError, msg=repr(value)):
                m.site_a_first_use(value, "p", {"x38": 0})
            with self.assertRaises(ValueError, msg=repr(value)):
                m.site_b_first_use(0, value, 10)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.entry_install(value, {}, 1, 2)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.resolver_fast_path({"cb8": value})

    def test_well_formed_preserved(self):
        gate = {"b270": 0, "b271": 3, "x438": 1,
                "x1068": 0x100, "x1060": 0, "b10e0": 0}
        self.assertEqual(m.site_a_sum([1, 2, -1]), 2)
        self.assertTrue(m.site_b_gate(gate))
        owner = {"c88": 5, "d18": 7, "d20": 1}
        self.assertEqual(m.site_c_prologue(owner),
                         {"c88": 0, "d18": 7, "d20": 7})
        self.assertEqual(m.site_a_first_use(0, "p", {"x38": 0}),
                         ("continue", "p"))
        self.assertEqual(m.site_b_first_use(0, 100, 10), ("continue", 95))
        self.assertEqual(m.site_c_first_use(0, 100, 10), ("continue", 90))
        self.assertEqual(m.site_d_first_use(1, "p"), "alt-0x5f86fcc")
        obj = {}
        self.assertEqual(m.entry_install(1, obj, 0x1234, 2), 0)
        self.assertEqual(obj, {"slot0": 0x1234})
        self.assertFalse(m.resolver_fast_path({"cb8": -1}))
        self.assertTrue(m.resolver_fast_path({"cb8": 5}))


if __name__ == "__main__":
    unittest.main()
