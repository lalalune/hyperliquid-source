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

m=load('object_destructor_5b3a0_115')
class T(unittest.TestCase):
    def test_rebound_refused(self):
        for name,bad in [("NODE_SIZE",0x99),("MASK64",0xFF),("PLT_DELETE",0x1234)]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError): m.destruct(m.Holder(nodes=["n"]))
            finally: setattr(m,name,orig)
    def test_pinned_still_works(self):
        trace=m.destruct(m.Holder(nodes=["n"]))
        self.assertIn(("free_node",0x63F0D80,0x18,"n"),trace)

if __name__=='__main__': unittest.main()
