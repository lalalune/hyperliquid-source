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

m=load('chain_reset_dispatch_4dc00_115')
def call():
    fs=m.FourthStruct(None)
    return m.run(0x1000,object(),7,fs,lambda v: None,lambda a: None,
                 lambda o: m.ProduceResult(1),lambda a: None,
                 lambda *a: 0,lambda a: None),fs
class T(unittest.TestCase):
    def test_rebound_refused(self):
        for name,bad in [("MASK64",0xFF),("INLINE","elsewhere")]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError): call()
            finally: setattr(m,name,orig)
    def test_pinned_still_works(self):
        (ret,trace),fs=call()
        self.assertEqual(ret,0); self.assertEqual(fs.field18,"struct+0x08")

if __name__=='__main__': unittest.main()
