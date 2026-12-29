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

m=load('group_sum_getter_115')
class BadMeta(type):
    @property
    def __call__(cls): raise RuntimeError("call boom")
class Bad(metaclass=BadMeta): pass
def obj():
    return {"addr":0x1000,"field10":{"addr":0x2000,"field8c0":5},
            "vec_begin":0,"vec_end":0,"field70":1,
            "inline_descs":[(1,[{"field28":3}])],"vec_descs":[]}
class T(unittest.TestCase):
    def test_exploding_call_refuses_with_valueerror(self):
        with self.assertRaises(ValueError): m.group_sum(obj(),Bad)
    def test_well_formed_still_works(self):
        self.assertEqual(m.group_sum(obj(),lambda *a: 10),10)
        out=[9]; self.assertEqual(m.getter(None,out,None,Bad),1); self.assertEqual(out,[0])

if __name__=='__main__': unittest.main()
