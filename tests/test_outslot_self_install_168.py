import importlib, importlib.util, os, sys
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    override = os.environ.get('MODULE_PATH')
    if override:
        sys.path.insert(0, str(Path(override).parent))
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    sys.path.insert(0, str(root/'tools'))
    return importlib.import_module(name)
import unittest

m=load('register_ttl_objects_115')
class T(unittest.TestCase):
    def test_reinstalling_same_object_keeps_it_live(self):
        slot=m.OutSlot(); obj=m.TtlMergeOperator()
        slot.install(obj); slot.install(obj)
        self.assertIs(slot.ptr,obj)
        self.assertFalse(obj.destroyed_via_d1); self.assertEqual(slot.disposed,[])
    def test_replacing_still_destroys_old(self):
        slot=m.OutSlot(); a=m.TtlMergeOperator(); b=m.TtlMergeOperator()
        slot.install(a); slot.install(b)
        self.assertIs(slot.ptr,b); self.assertTrue(a.destroyed_via_d1)

if __name__=='__main__': unittest.main()
