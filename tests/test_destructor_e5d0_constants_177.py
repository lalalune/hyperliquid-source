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

m=load('destructor_5d5e5d0_115')
def obj():
    return {"trees":{o:None for o in m.TREE_OFFSETS},
            "strings":{o:m.StringField("inline") for o in m.STRING_OFFSETS}}
class T(unittest.TestCase):
    def test_rebound_refused(self):
        for name,bad in [("NODE_SIZE",0x99),("MASK64",0xFF),("TREE_OFFSETS",(0,))]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError): m.destroy_object(obj())
            finally: setattr(m,name,orig)
    def test_pinned_still_works(self):
        self.assertEqual(m.destroy_object(obj()),[])
        o=obj(); o["trees"][0x318]=m.Node("n")
        self.assertEqual(m.destroy_object(o),[("delete-node","n",0x60)])

if __name__=='__main__': unittest.main()
