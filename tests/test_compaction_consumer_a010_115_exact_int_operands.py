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

import compaction_consumer_a010_115 as m


class _I(int):
    def __and__(self, other):
        return 0
    def __or__(self, other):
        return 0
    def __rshift__(self, other):
        return 0


class ExactIntOperands(unittest.TestCase):
    def test_malformed_refused(self):
        level = {f: 0 for f in m.LEVEL_FIELDS}
        for value in (True, _I(5), "5", 5.0, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.s32(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.s64(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.div100(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.scalar_sum([(False, value)])
            with self.assertRaises(ValueError, msg=repr(value)):
                m.ratio_for_level(level, 0, value, 1)
            bad = dict(level, f10=value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.metric_values(bad, 0, 0, 0.0, 0.0, 0.0)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.snapshot_add(level, bad)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.sum_ratio(dict(level, f30=value), 1, 1)
        for value in (True, "1", None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.div_double(value, 1.0)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.metric_values(level, 0, 0, value, 0.0, 0.0)
        with self.assertRaises(ValueError):
            m.scalar_sum([("false", 1)])
        with self.assertRaises(ValueError):
            m.map_at({1: "x"}, True)

    def test_well_formed_preserved(self):
        level = {f: 0 for f in m.LEVEL_FIELDS}
        self.assertEqual(m.s32(0xFFFFFFFF), -1)
        self.assertEqual(m.s64(1 << 63), -(1 << 63))
        self.assertEqual(m.div100(12345), (123, 45))
        self.assertEqual(m.scalar_sum([(False, 5), (True, "x")]), 5)
        self.assertEqual(m.ratio_for_level(
            dict(level, f20=3, f10=1, f30=6, f28=2), 1), 2.0)
        self.assertEqual(m.metric_values(level, 2, 3, 1, 2, 3)[3], 1.0)
        self.assertEqual(m.snapshot_add(level, dict(level, f00=7))["f00"], 7)
        self.assertEqual(m.sum_ratio(dict(level, f30=6), 2, 1), 2.0)
        self.assertEqual(m.div_double(1, 2), 0.5)
        self.assertEqual(m.map_at({1: "x"}, 1), "x")


if __name__ == "__main__":
    unittest.main()
