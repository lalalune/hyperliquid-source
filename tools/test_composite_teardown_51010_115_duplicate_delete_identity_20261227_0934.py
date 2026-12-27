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
_spec = importlib.util.spec_from_file_location("composite_teardown_51010_115", HERE / "composite_teardown_51010_115.py")
target = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(target)

class T(unittest.TestCase):
    def test_member_also_heap_string_refuses(self):
        obj = target.CompositeObject(
            member="x",
            first=[target.StringField("x", 3, False)])
        with self.assertRaises(ValueError):
            target.teardown_composite(obj)
        self.assertEqual(obj.first_count, 1)
    def test_duplicate_across_arrays_refuses(self):
        obj = target.CompositeObject(
            first=[target.StringField("y", 3, False)],
            second=[target.StringField("y", 3, False)])
        with self.assertRaises(ValueError):
            target.teardown_composite(obj)
    def test_inline_exempt(self):
        obj = target.CompositeObject(
            member="x",
            first=[target.StringField("x", 3, True)])
        events = target.teardown_composite(obj)
        self.assertIn(("delete", "x", 0x290), events)

if __name__ == "__main__":
    unittest.main()
