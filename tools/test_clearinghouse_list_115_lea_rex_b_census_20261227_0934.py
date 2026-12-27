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
_spec = importlib.util.spec_from_file_location("clearinghouse_list_115", HERE / "clearinghouse_list_115.py")
target = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(target)

class T(unittest.TestCase):
    def test_rex_b_lea_counted(self):
        for rex in ("48", "49", "4c", "4d"):
            code = bytes.fromhex(rex + "8d0500000000")
            target.text = lambda data, code=code: (0x1000, code)
            self.assertEqual(target.lea_census(b"x", 0x1007), 1, rex)

if __name__ == "__main__":
    unittest.main()
