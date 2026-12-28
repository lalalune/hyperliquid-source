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

m=load('default_gated_predicate_getter_115')
def outer(slot):
    return {"field788":{"field950":{"slot":slot},"field30":0}}
class T(unittest.TestCase):
    def test_rebound_default_slot_refused(self):
        m.DEFAULT_SLOT="foreign"
        try:
            with self.assertRaises(ValueError): m.predicate_getter(outer("foreign"),[9])
        finally: m.DEFAULT_SLOT="default-0x5d89610"
    def test_well_formed_still_works(self):
        out=[9]; self.assertEqual(m.predicate_getter(outer("default-0x5d89610"),out),1); self.assertEqual(out,[0])
        out=[9]; self.assertEqual(m.predicate_getter(outer(lambda o,a:0x1FF),out),1); self.assertEqual(out,[0xFF])

if __name__=='__main__': unittest.main()
