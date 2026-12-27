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

m=load('guard_exchange_c700_115')
def state(): return {"gate":1,"object":{"flag":1,"field30":0x12345678}}
class T(unittest.TestCase):
    def test_rebound_masks_refused_untouched(self):
        for name,bad in [("MASK32",0xFF),("MASK64",0xFF)]:
            orig=getattr(m,name); setattr(m,name,bad); st=state()
            try:
                with self.assertRaises(ValueError): m.guard_exchange(st,9)
            finally: setattr(m,name,orig)
            self.assertEqual(st["object"]["field30"],0x12345678)
    def test_well_formed_still_works(self):
        st=state(); self.assertEqual(m.guard_exchange(st,9),0x12345678)
        self.assertEqual(st["object"]["field30"],9)
        st["gate"]=0; self.assertEqual(m.guard_exchange(st,5),0)

if __name__=='__main__': unittest.main()
