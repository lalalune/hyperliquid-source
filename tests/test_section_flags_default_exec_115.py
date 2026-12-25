"""Regression: a section row without flags is allocated (default 2), not executable.

Main treats a missing flags field as allocated in the section lookups of
re011_storage_read115.va_offset and re015_restart_threshold_115.locate, so the
same row must not raise KeyError when executable=True is requested: default
flags 2 has no execute bit, so the lookup raises its documented ValueError.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))
for _name, _attrs in (
        ("elf_index", {"sections": lambda blob: [],
                       "unwind_index": lambda *a: []}),
        ("fde_extents", {"eh_frame_records": lambda blob, sections: (None, []),
                         "uleb": lambda *a: (0, 0)})):
    if _name not in sys.modules:
        _mod = types.ModuleType(_name)
        for _k, _v in _attrs.items():
            setattr(_mod, _k, _v)
        sys.modules[_name] = _mod


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


CASES = [("re011_storage_read115", "va_offset"),
         ("re015_restart_threshold_115", "locate")]


class TestMissingFlagsExecutable(unittest.TestCase):
    def test_missing_flags_allocated_but_not_executable(self):
        for name, func in CASES:
            mod = _load(name)
            lookup = getattr(mod, func)
            with self.subTest(module=name):
                row = {"name": ".text", "type": 1, "address": 0x1000,
                       "offset": 0x200, "size": 0x100}  # no flags field
                # Allocated by default: plain lookup succeeds.
                result = lookup([dict(row)], 0x1010, 4)
                offset = result[1] if isinstance(result, tuple) else result
                self.assertEqual(offset, 0x210)
                # Default flags 2 is not executable: documented ValueError,
                # not a KeyError on the missing field.
                with self.assertRaises(ValueError):
                    lookup([dict(row)], 0x1010, 4, executable=True)
                # Control: explicit allocated+executable flags still match.
                result = lookup([dict(row, flags=6)], 0x1010, 4,
                                executable=True)
                offset = result[1] if isinstance(result, tuple) else result
                self.assertEqual(offset, 0x210)


if __name__ == "__main__":
    unittest.main()
