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

m=load('element_prepare_115')
class BadMeta(type):
    @property
    def __call__(cls): raise RuntimeError("call boom")
class Bad(metaclass=BadMeta): pass
class T(unittest.TestCase):
    def test_exploding_call_refused_before_zeroing(self):
        el={}; holder={"counter":0,"ready":0}
        coll={"field_0x00":1,"first":[el],"second":[]}
        with self.assertRaises(ValueError): m.element_prepare(holder,coll,Bad)
        self.assertEqual(el,{}); self.assertEqual(holder["ready"],0)
    def test_well_formed_still_works(self):
        el={}; holder={"counter":0,"ready":0}; seen=[]
        coll={"field_0x00":1,"first":[el],"second":[]}
        log=m.element_prepare(holder,coll,lambda e: seen.append(e))
        self.assertEqual(seen,[el]); self.assertTrue(el["zeroed_0xa88"]); self.assertEqual(holder["ready"],1)

if __name__=='__main__': unittest.main()
