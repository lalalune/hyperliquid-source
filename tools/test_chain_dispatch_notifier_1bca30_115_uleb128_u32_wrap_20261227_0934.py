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
_spec = importlib.util.spec_from_file_location("chain_dispatch_notifier_1bca30_115", HERE / "chain_dispatch_notifier_1bca30_115.py")
target = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(target)

class T(unittest.TestCase):
    def test_wraps_esi(self):
        self.assertEqual(target.uleb128_encode(2**32 + 1), b"\x01")
        self.assertEqual(target.uleb128_encode(-1), bytes.fromhex("ffffffff0f"))
    def test_control(self):
        self.assertEqual(target.uleb128_encode(0x80), bytes.fromhex("8001"))

if __name__ == "__main__":
    unittest.main()
