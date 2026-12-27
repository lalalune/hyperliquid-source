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
_spec = importlib.util.spec_from_file_location("compaction_data_row_115", HERE / "compaction_data_row_115.py")
target = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(target)

class T(unittest.TestCase):
    def test_wide_int_keys_resolve(self):
        wide = {k + 2**32: 1.0 for k in range(1, 22)}
        plain = {k: 1.0 for k in range(1, 22)}
        self.assertEqual(target.format_row("L", wide),
                         target.format_row("L", plain))
    def test_duplicate_native_key_refuses(self):
        dup = {k: 1.0 for k in range(1, 22)}
        dup[1 + 2**32] = 2.0
        with self.assertRaises(ValueError):
            target.format_row("L", dup)

if __name__ == "__main__":
    unittest.main()
