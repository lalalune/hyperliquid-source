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
_spec = importlib.util.spec_from_file_location("chain_histogram_snapshot_115", HERE / "chain_histogram_snapshot_115.py")
target = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(target)

class T(unittest.TestCase):
    def test_early_return_wraps_seed(self):
        self.assertEqual(target.advance_seed(2**32 + 5, 10, 1), (5, 1))
        self.assertEqual(target.advance_seed(-1, 10, 0), (0xFFFFFFFF, 1))
    def test_control(self):
        self.assertEqual(target.advance_seed(5, 10, 1), (5, 1))

if __name__ == "__main__":
    unittest.main()
