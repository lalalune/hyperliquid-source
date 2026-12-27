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
_spec = importlib.util.spec_from_file_location("bytewise_reverse_factories115", HERE / "bytewise_reverse_factories115.py")
target = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(target)

class T(unittest.TestCase):
    def test_guard_byte_wraps(self):
        f = target.make_factory("bytewise")
        f.guard = 256
        obj = f.call()
        self.assertIsNotNone(obj)
        self.assertIs(obj, f.instance)
        g = target.make_factory("reverse", pre_initialized=True)
        g.guard = 257
        self.assertIs(g.call(), g.instance)

if __name__ == "__main__":
    unittest.main()
