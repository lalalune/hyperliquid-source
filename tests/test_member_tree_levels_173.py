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

m=load('member_tree_teardown_573f0_115')
def nodes(): return {1:{"next":None,"child":None,"string":("x",None)}}
class T(unittest.TestCase):
    def test_rebound_constants_refused(self):
        for name,bad in [("FRAME_LEVELS",5),("MANUAL_LEVELS",0),("NODE_SIZE",0x10)]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError): m.teardown(1,nodes())
            finally: setattr(m,name,orig)
    def test_well_formed_still_works(self):
        self.assertEqual(m.teardown(1,nodes()),
            [("member_call",1,0x5D35C30),("dispose_string",1,"manual","short"),("free_node",1,0x58)])
        self.assertEqual(m.teardown(None,{}),[])

if __name__=='__main__': unittest.main()
