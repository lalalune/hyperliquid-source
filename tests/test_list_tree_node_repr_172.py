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

m=load('list_tree_teardown_115')
class Evil:
    def __repr__(self): raise RuntimeError("repr boom")
class T(unittest.TestCase):
    def test_repr_raising_node_refuses_with_valueerror(self):
        with self.assertRaises(ValueError):
            m.destroy_list(1,{1:{"next":0,"child":0,"extra":Evil()}})
    def test_well_formed_still_works(self):
        self.assertEqual(m.destroy_list(1,{1:{"next":0,"child":2},2:{"next":0,"child":0}}),
                         [(2,0x30),(1,0x30)])
        self.assertEqual(m.destroy_list(0,{}),[])

if __name__=='__main__': unittest.main()
