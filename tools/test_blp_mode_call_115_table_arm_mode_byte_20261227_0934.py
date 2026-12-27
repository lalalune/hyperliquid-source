import importlib.util, pathlib, sys, types, unittest
HERE = pathlib.Path(__file__).resolve().parent
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ("artifacts", "freeze_snapshot_115", "fde_extents", "elf_index"):
    sys.modules.setdefault(_n, _Stub(_n))
if isinstance(sys.modules.get("artifacts"), _Stub):
    sys.modules["artifacts"].ROOT = pathlib.Path("/tmp")
if isinstance(sys.modules.get("freeze_snapshot_115"), _Stub):
    sys.modules["freeze_snapshot_115"].TARGET = pathlib.Path("/tmp")
    sys.modules["freeze_snapshot_115"].SHA256 = "x"
    sys.modules["freeze_snapshot_115"].RELATIVE = "x"
_spec = importlib.util.spec_from_file_location("blp_mode_call_115", HERE / "blp_mode_call_115.py")
target = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(target)

import struct
class T(unittest.TestCase):
    def test_mode_byte_wraps(self):
        seen = []
        def fake_read_va(data, va, n):
            seen.append(va)
            return struct.pack("<i", 16)
        target.read_va = fake_read_va
        self.assertEqual(target.table_arm(b"x", 256), target.MODE_TABLE + 16)
        self.assertEqual(seen[-1], target.MODE_TABLE)
        self.assertEqual(target.table_arm(b"x", 263), target.MODE_TABLE + 16)
        self.assertEqual(seen[-1], target.MODE_TABLE + 28)
        with self.assertRaises(ValueError):
            target.table_arm(b"x", 264)

if __name__ == "__main__":
    unittest.main()
