import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import register_encryption_builtins_115 as m


class _S(str):
    def endswith(self, suffix):
        return True


class ExactStrOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (_S("x://test"), b"x", 5, None, True):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.ends_with(value, "://test")
            with self.assertRaises(ValueError, msg=repr(value)):
                m.PatternEntry(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.PatternEntry("CTR").matches(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.invoke_cipher(value)
        with self.assertRaises(ValueError):
            m.PatternEntry("CTR", [(b"://test", 2)])
        with self.assertRaises(ValueError):
            m.PatternEntry("CTR", [], offset50=True)
        with self.assertRaises(ValueError):
            m.manager_op(0, True)
        with self.assertRaises(ValueError):
            m.manager_op("x", 0)

    def test_well_formed_preserved(self):
        self.assertTrue(m.ends_with("x://test", "://test"))
        self.assertFalse(m.ends_with("x", "://test"))
        entry = m.PatternEntry("CTR", [("://test", 2)])
        self.assertTrue(entry.matches("CTR://test"))
        self.assertFalse(entry.matches("CTR://nope"))
        self.assertEqual(m.invoke_cipher("ROT13:x")["colon_pos"], 5)
        self.assertTrue(m.invoke_e_("x://test", None)[
            "resolved_rot13_options"])
        self.assertEqual(m.manager_op(0, 1), "clone")
        registry = m.register_encryption_builtins()
        self.assertTrue(registry.registered)


if __name__ == "__main__":
    unittest.main()
