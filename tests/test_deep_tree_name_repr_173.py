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

m=load('deep_tree_teardown_55d50_115')
class Evil:
    def __repr__(self): raise RuntimeError("repr boom")
class T(unittest.TestCase):
    def test_repr_raising_name_refuses_with_valueerror(self):
        node=m.Node(Evil()); node.disposed=True
        with self.assertRaises(ValueError): m.teardown(node,[])
        ref=m.Ref(Evil(),owners=0)
        with self.assertRaises(ValueError): m.release(ref,[])
    def test_well_formed_still_works(self):
        events=[]; m.teardown(m.Node("root"),events)
        self.assertEqual(events,[("delete_node","root",0x50)])

if __name__=='__main__': unittest.main()
