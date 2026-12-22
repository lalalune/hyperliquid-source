"""Exact FDE entry guard for extent() in tools/third_step_caller_115.py."""
import importlib.util
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class IntSub(int):
    pass


class StrSub(str):
    pass


class DictSub(dict):
    pass


def load():
    artifacts = types.ModuleType("artifacts")
    artifacts.ROOT = ROOT
    artifacts.check = lambda *args: None
    artifacts.manifest_item = lambda *args: {}
    fde = types.ModuleType("fde_extents")
    fde.fde_extents = lambda data: (None, [], None)
    freeze = types.ModuleType("freeze_snapshot_115")
    for name in ("direct_calls", "read_va",
                 "relative_relocations", "rip_target"):
        setattr(freeze, name, lambda *args: None)
    stubs = {"artifacts": artifacts, "fde_extents": fde,
             "freeze_snapshot_115": freeze}
    saved = {k: sys.modules.get(k) for k in stubs}
    sys.modules.update(stubs)
    try:
        spec = importlib.util.spec_from_file_location(
            "third_step_caller_115",
            ROOT / "tools" / "third_step_caller_115.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        for key, value in saved.items():
            if value is None:
                sys.modules.pop(key, None)
            else:
                sys.modules[key] = value


class ExtentEntryTests(unittest.TestCase):
    def test_malformed_entries_refuse_cleanly(self):
        m = load()
        bad = [[123], [{"start": 0x1000}], [{"end": 0x1100}],
               [{"start": True, "end": 2}],
               [{"start": 0, "end": True}],
               [{"start": IntSub(0x1000), "end": 0x1100}],
               [{"start": "0", "end": 2}],
               [{"start": 0x1100, "end": 0x1000}],
               [{StrSub("start"): 0x1000, StrSub("end"): 0x1100}],
               [DictSub(start=0x1000, end=0x1100)],
               [{"start": 0x1000, "end": 0x1100}, 123]]
        for fdes in bad:
            with self.subTest(fdes=fdes):
                with self.assertRaisesRegex(ValueError, "exact dict"):
                    m.extent(fdes, 0x1010)
        good = [{"fde": 1, "cie": 2, "start": 0x1000,
                 "end": 0x1100, "lsda": None},
                {"start": 0x2000, "end": 0x2000}]
        self.assertEqual(m.extent(good, 0x1010), (0x1000, 0x1100))


if __name__ == "__main__":
    unittest.main()
