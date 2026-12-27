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
_spec = importlib.util.spec_from_file_location("composite_destructor_50de0_115", HERE / "composite_destructor_50de0_115.py")
target = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(target)

class T(unittest.TestCase):
    def test_duplicate_pointer_token_refuses(self):
        obj = target.CompositeObject("o", ptr_first=["p", "p"])
        with self.assertRaises(ValueError):
            target.destroy_composite(obj)
    def test_duplicate_heap_string_refuses(self):
        elem = target.Element("e", ("heap", "s", 3))
        obj = target.CompositeObject("o", elem_first=[elem],
                                     elem_second=[elem])
        with self.assertRaises(ValueError):
            target.destroy_composite(obj)
    def test_distinct_identities_ok(self):
        obj = target.CompositeObject("o", ptr_first=["p", "q"])
        events = target.destroy_composite(obj)
        self.assertEqual(events.count(("destroy", "p")), 1)

if __name__ == "__main__":
    unittest.main()
