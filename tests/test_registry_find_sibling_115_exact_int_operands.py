import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import registry_find_sibling_115 as m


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
                m.Status(code=value).is_ok()
            control = m.SharedControl()
            control.use_count = value
            with self.assertRaises(ValueError, msg=repr(value)):
                control.acquire()
            control = m.SharedControl()
            control.weak_count = value
            with self.assertRaises(ValueError, msg=repr(value)):
                control.release()
            with self.assertRaises(ValueError, msg=repr(value)):
                m.value_byte03(m.Value(code=value))
            with self.assertRaises(ValueError, msg=repr(value)):
                m.kind_dispatch(None, None, None,
                                m.TableNode("n", kind=value),
                                "a", "b", None, None)
            with self.assertRaises(ValueError, msg=repr(value)):
                m._resolve_node(m.Desc(offset=value), 0x1000, {})
            with self.assertRaises(ValueError, msg=repr(value)):
                m._resolve_node(m.Desc(flags=value), 0x1000, {})
            with self.assertRaises(ValueError, msg=repr(value)):
                m.entry(None, m.Value(has_value=value), None,
                        m.Desc(), "a", "b", None, None)
        for value in ("1", 1.9, _I(1), None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.entry(None, m.Value(has_value=0), None,
                        m.Desc(flag_b1=value), "a", "b", None, None)

    def test_well_formed_preserved(self):
        self.assertTrue(m.Status(code=0x100).is_ok())
        self.assertFalse(m.Status(code=1).is_ok())
        control = m.SharedControl()
        control.acquire()
        self.assertEqual(control.use_count, 2)
        control.use_count = 1
        control.release()
        self.assertTrue(control.destroyed)
        self.assertEqual(m.value_byte03(m.Value(code=0x1AB000000)), 0xAB)
        self.assertIsNone(m._resolve_node(m.Desc(offset=-8), 0x1000, {}))


if __name__ == "__main__":
    unittest.main()
