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
_spec = importlib.util.spec_from_file_location("compaction_stats_header_115", HERE / "compaction_stats_header_115.py")
target = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(target)

class T(unittest.TestCase):
    def test_wide_int_keys_resolve(self):
        wide = {k + 2**32: v for k, v in target.SECOND.items()}
        self.assertEqual(target.header_row("Level", wide),
                         target.header_row("Level"))
    def test_duplicate_native_key_refuses(self):
        dup = dict(target.SECOND)
        dup[1 + 2**32] = "Other"
        with self.assertRaises(TypeError):
            target.header_row("Level", dup)

if __name__ == "__main__":
    unittest.main()
