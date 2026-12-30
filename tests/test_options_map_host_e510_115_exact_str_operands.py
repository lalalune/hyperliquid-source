import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

if "options_string_parser_115" not in sys.modules:
    _mod = types.ModuleType("options_string_parser_115")
    _mod.parse = lambda text: (0, {"id": "x"}, "")
    sys.modules["options_string_parser_115"] = _mod

import options_map_host_e510_115 as m


class _S(str):
    pass


class _D(dict):
    pass


class ExactStrOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (_S("plain"), True, 1, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.id_configure_helper(value, "oid", {}, "")
            with self.assertRaises(ValueError, msg=repr(value)):
                m.id_configure_helper("plain", value, {}, "")
            with self.assertRaises(ValueError, msg=repr(value)):
                m._cstr_prefix(value)
        for caller in ([], _D(), {"a": 1}, {1: "a"}, "ab"):
            with self.assertRaises(ValueError, msg=repr(caller)):
                m.id_configure_helper("plain", "oid", caller, "")
        with self.assertRaises(ValueError):
            m.configure_host(_S("plain"), None, None, {}, "", None, None)
        with self.assertRaises(ValueError):
            m.configure_host("plain", None, None, [], "", None, None)

    def test_well_formed_preserved(self):
        self.assertEqual(m.id_configure_helper("", "oid", {}, ""),
                         (m.OK, "oid", {}))
        self.assertEqual(m.id_configure_helper("plain", "oid", {}, ""),
                         (m.OK, "plain", {}))
        self.assertEqual(m._cstr_prefix("a\x00b"), "a")
        self.assertEqual(
            m.configure_host("", None, None, {}, "", None, None),
            (m.OK, "", {}, m.EMPTY_PATH))


if __name__ == "__main__":
    unittest.main()
