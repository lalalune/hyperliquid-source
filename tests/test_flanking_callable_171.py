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

m=load('flanking_getters_115')
class BadMeta(type):
    @property
    def __call__(cls): raise RuntimeError("call boom")
class Bad(metaclass=BadMeta): pass
class T(unittest.TestCase):
    def test_exploding_call_lookup_refuses_with_valueerror(self):
        out=[0]
        with self.assertRaises(ValueError):
            m.virtual_getter(out,{"vptr":{"slot478":Bad}})
        self.assertEqual(out,[0])
        with self.assertRaises(ValueError):
            m.delegating_getter({"field788":{"field28":1}},[0],Bad)
    def test_well_formed_getters_still_work(self):
        out=[0]
        self.assertEqual(m.virtual_getter(out,{"vptr":{"slot478":lambda o:0x1FF}}),1)
        self.assertEqual(out,[0xFF])

if __name__=='__main__': unittest.main()
