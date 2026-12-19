"""Standalone tests: exact-int inputs in re015_build_selection_115."""
import enum
import importlib.util
import pathlib
import sys
import types
import unittest

# The tool imports ELF helpers at module level; stub them so this test
# exercises only the pure model helpers below.
for _name in ("elf_index", "fde_extents"):
    _stub = types.ModuleType(_name)
    _stub.sections = lambda *a, **k: None
    _stub.unwind_index = lambda *a, **k: None
    _stub.eh_frame_records = lambda *a, **k: None
    sys.modules.setdefault(_name, _stub)

_PATH = (pathlib.Path(__file__).resolve().parents[1]
         / "tools" / "re015_build_selection_115.py")
_spec = importlib.util.spec_from_file_location("re015_build_selection_115", _PATH)
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


class Delimiter(enum.IntEnum):
    SPACE = 32


class ExactIntTest(unittest.TestCase):
    def test_plain_int_still_works(self):
        self.assertEqual(mod.ascii_trim_split(b" a b ", 32), [b"a", b"b"])
        secs = [{"type": 1, "flags": 2, "address": 0x1000,
                 "size": 0x100, "offset": 0x400}]
        self.assertEqual(mod.file_offset(secs, 0x1000, 1), 0x400)

    def test_bool_delimiter_rejected(self):
        with self.assertRaises(ValueError):
            mod.ascii_trim_split(b"a\x01b", True)

    def test_int_subclass_delimiter_rejected(self):
        with self.assertRaises(ValueError):
            mod.ascii_trim_split(b"a b", Delimiter.SPACE)

    def test_bool_address_and_size_rejected(self):
        secs = [{"type": 1, "flags": 2, "address": 0x1000,
                 "size": 0x100, "offset": 0x400}]
        with self.assertRaises(ValueError):
            mod.file_offset(secs, 0x1000, True)
        with self.assertRaises(ValueError):
            mod.file_offset(secs, True, 1)


if __name__ == "__main__":
    unittest.main()
