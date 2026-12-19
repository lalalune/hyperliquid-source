import importlib.util
import sys
import types
import unittest
from pathlib import Path


def _load():
    stubs = {
        "artifacts": {"ROOT": Path("/tmp"), "check": lambda *a: None,
                      "manifest_item": lambda *a: {}},
        "fde_extents": {"fde_extents": lambda data: (None, [], None)},
        "freeze_snapshot_115": {
            "frame": lambda f, v: None,
            "read_va": lambda d, v, s: b"\x90" * s,
            "relative_relocations": lambda d: {},
            "text": lambda d: (0, b""),
        },
    }
    for name, attrs in stubs.items():
        if name not in sys.modules:
            mod = types.ModuleType(name)
            for key, value in attrs.items():
                setattr(mod, key, value)
            sys.modules[name] = mod
    path = (Path(__file__).resolve().parents[1]
            / "tools" / "hourly_line_framing_115.py")
    spec = importlib.util.spec_from_file_location("hourly_line_framing_115", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mod = _load()
CODE = b"\xe8\x00\x00\x00\x00"  # call +0: target = base + 5


class EvilInt(int):
    def __eq__(self, other):
        return True

    __hash__ = int.__hash__


class ExactTypeTests(unittest.TestCase):
    def test_genuine_values_unchanged(self):
        self.assertEqual(mod.direct_call_sites(CODE, 0x1000, 0x1005), [0x1000])
        self.assertEqual(mod.direct_call_sites(CODE, 0x1000, 0), [])
        self.assertEqual(mod.callees(CODE, 0x1000, 0x1000, 0x1005), {0x1005})
        find = mod.extents([{"start": 0x1000, "end": 0x2000}])
        self.assertEqual(find(0x1500), (0x1000, 0x2000))
        mod.fixed(b"\x90", 0x1000, "90")
        self.assertEqual(mod.render({"a": 1}), b'{\n  "a": 1\n}\n')

    def test_int_subclass_and_bool_refused(self):
        with self.assertRaises(ValueError):
            mod.direct_call_sites(CODE, 0x1000, EvilInt(0))
        with self.assertRaises(ValueError):
            mod.direct_call_sites(CODE, True, 6)
        with self.assertRaises(ValueError):
            mod.callees(CODE, 0x1000, EvilInt(0x1000), 0x1005)
        with self.assertRaises(ValueError):
            mod.fixed(b"\x90", EvilInt(0x1000), "90")
        find = mod.extents([{"start": 0x1000, "end": 0x2000}])
        with self.assertRaises(ValueError):
            find(EvilInt(0x1500))
        with self.assertRaises(ValueError):
            mod.extents([{"start": EvilInt(0x1000), "end": 0x2000}])


if __name__ == "__main__":
    unittest.main()
