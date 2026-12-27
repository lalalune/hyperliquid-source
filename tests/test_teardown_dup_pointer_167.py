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

m=load('object_teardown_516f0_115')
class T(unittest.TestCase):
    def test_repeated_pointer_is_refused(self):
        obj=m.empty_obj()
        obj["list_a8"]=m.Node(0x1000,"a",m.Node(0x1000,"b"))
        with self.assertRaises(ValueError): m.object_teardown(obj)
    def test_distinct_pointers_still_teardown(self):
        obj=m.empty_obj()
        obj["list_a8"]=m.Node(0x1000,"a",m.Node(0x2000,"b"))
        ops=m.object_teardown(obj)
        self.assertEqual(ops,[("teardown_call","a"),("delete",0x1000,0x30),("teardown_call","b"),("delete",0x2000,0x30)])

if __name__=='__main__': unittest.main()
