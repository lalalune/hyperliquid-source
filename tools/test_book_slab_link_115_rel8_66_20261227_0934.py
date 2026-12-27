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
_spec = importlib.util.spec_from_file_location("book_slab_link_115", HERE / "book_slab_link_115.py")
target = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(target)

VA = 0x12340000
def _t(code):
    return target.decode(lambda a, n: (code + b"\x90" * 32)[:n], VA).target
class T(unittest.TestCase):
    def test_66_rel8_truncates(self):
        self.assertEqual(_t(bytes.fromhex("66eb00")), 0x0003)
        self.assertEqual(_t(bytes.fromhex("667400")), 0x0003)
        self.assertEqual(_t(bytes.fromhex("66ebfe")), 0x0001)
    def test_controls(self):
        self.assertEqual(_t(bytes.fromhex("eb00")), VA + 2)
        self.assertEqual(_t(bytes.fromhex("6648eb00")), VA + 4)

if __name__ == "__main__":
    unittest.main()
