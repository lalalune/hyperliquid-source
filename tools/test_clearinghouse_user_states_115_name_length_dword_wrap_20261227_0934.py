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
_spec = importlib.util.spec_from_file_location("clearinghouse_user_states_115", HERE / "clearinghouse_user_states_115.py")
target = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(target)

import struct
class T(unittest.TestCase):
    def test_length_wraps_dword(self):
        img = bytearray(0x3000)
        img[0x1000:0x1007] = b"\x48\x8d\x35" + struct.pack("<i", 0x2000 - 0x1007)
        img[0x1007:0x100c] = b"\xba\x01\x00\x00\x00"
        img[0x2000] = 65
        target.read_va = lambda data, va, n: bytes(data[va:va + n])
        self.assertEqual(target.name_at(bytes(img), 0x1000, 2**32 + 1), (0x2000, "A"))

if __name__ == "__main__":
    unittest.main()
