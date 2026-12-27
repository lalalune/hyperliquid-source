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
_spec = importlib.util.spec_from_file_location("chain_reset_dispatch_4dc00_115", HERE / "chain_reset_dispatch_4dc00_115.py")
target = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(target)

class T(unittest.TestCase):
    def test_non_acquired_return_is_eax(self):
        value, _ = target.run(
            0x1000, object(), 0, target.FourthStruct(None),
            lambda t: target.LookupResult(1, 1), lambda a: None,
            lambda s: target.ProduceResult(0), lambda a: None,
            lambda *a: 2**32 + 5, lambda a: None)
        self.assertEqual(value, 5)

if __name__ == "__main__":
    unittest.main()
