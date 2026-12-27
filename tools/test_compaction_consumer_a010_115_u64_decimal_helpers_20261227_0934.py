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
_spec = importlib.util.spec_from_file_location("compaction_consumer_a010_115", HERE / "compaction_consumer_a010_115.py")
target = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(target)

class T(unittest.TestCase):
    def test_wraps_u64(self):
        self.assertEqual(target.div100(2**64 + 100), (1, 0))
        self.assertEqual(target.digit_count(2**64), 1)
        self.assertEqual(target.digit_count(-1), 20)
    def test_control(self):
        self.assertEqual(target.div100(12345), (123, 45))
        self.assertEqual(target.digit_count(12345), 5)

if __name__ == "__main__":
    unittest.main()
