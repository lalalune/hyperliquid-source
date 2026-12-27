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
_spec = importlib.util.spec_from_file_location("catchup_initial_state_115", HERE / "catchup_initial_state_115.py")
target = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(target)

class T(unittest.TestCase):
    def test_rex_b_lea_site(self):
        self.assertEqual(target.disp_sites(bytes.fromhex("498d0500000000")), {3: 7})
        self.assertEqual(target.disp_sites(bytes.fromhex("4d8b0500000000")), {3: 7})
        self.assertEqual(target.disp_sites(bytes.fromhex("488d0500000000")), {3: 7})

if __name__ == "__main__":
    unittest.main()
