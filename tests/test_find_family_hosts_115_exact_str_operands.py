import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import find_family_hosts_115 as m


class _S(str):
    def strip(self, *a):
        return "lied"
    def find(self, *a):
        return -1


class _I(int):
    def __rshift__(self, other):
        return 0


class ExactStrOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (_S(" x "), 1, None, b"x"):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.trim(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.ends_with(value, "x")
            with self.assertRaises(ValueError, msg=repr(value)):
                m.str_compare(value, "x")
            with self.assertRaises(ValueError, msg=repr(value)):
                m.move_assign([None], value)
        with self.assertRaises(ValueError):
            m.value_extract("a;b", True, [None])
        with self.assertRaises(ValueError):
            m.value_extract(_S("a;b"), 0, [None])
        with self.assertRaises(ValueError):
            m.value_extract("a;b", 0, (None,))
        with self.assertRaises(ValueError):
            m.move_assign((None,), "x")
        for code in (True, _I(5), "5", 5.0, None):
            with self.assertRaises(ValueError, msg=repr(code)):
                m.value_byte03(m.Status(code=code))
        with self.assertRaises(ValueError):
            m.find_norm(_S("plain"), "fb", None)
        with self.assertRaises(ValueError):
            m.find_norm("plain", _S("fb"), None)
        table = types.SimpleNamespace(count=0, nodes=[], bucket_count=1,
                                      _bucket_nodes=lambda b: [])
        with self.assertRaises(ValueError):
            m.name_lookup(_S("a.b"), table, [None])

    def test_well_formed_preserved(self):
        self.assertEqual(m.trim(" x "), "x")
        self.assertEqual(m.trim("   "), " ")
        cursor = [None]
        status, value = m.value_extract("a;b", 0, cursor)
        self.assertTrue(status.is_ok())
        self.assertEqual((value, cursor[0]), ("a", 1))
        self.assertEqual(m.ends_with("abc", "bc"), 1)
        self.assertEqual(m.ends_with("abc", "d"), 0)
        self.assertEqual(m.ends_with("abc", ""), 1)
        self.assertLess(m.str_compare("a", "b"), 0)
        self.assertEqual(m.str_compare("ab", "ab"), 0)
        holder = [None]
        self.assertEqual(m.move_assign(holder, "x"), "x")
        self.assertEqual(holder, ["x"])
        self.assertEqual(m.value_byte03(m.Status(code=0xAB000000)), 0xAB)
        self.assertEqual(m.value_byte03(m.Status(code=0x1AB000000)), 0xAB)
        self.assertEqual(m.find_norm("plain", "fb", None),
                         (m.Status.ok(), "plain"))


if __name__ == "__main__":
    unittest.main()
