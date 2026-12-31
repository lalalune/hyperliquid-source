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

m=load('record_init_515b0_115')
class T(unittest.TestCase):
    def test_mutated_tables_are_refused(self):
        orig_w=list(m.SCALAR_WRITES); orig_z=list(m.ZERO_BLOCKS)
        try:
            for bad in [(True,1,0),(-1,1,0),(0,-1,0),(0,1.5,0),("x",1,0),(0,1)]:
                m.SCALAR_WRITES=orig_w+[bad]
                with self.assertRaises(ValueError): m.established_offsets()
            m.SCALAR_WRITES=orig_w
            for bad in ["x",-16,True,1.5]:
                m.ZERO_BLOCKS=orig_z+[bad]
                with self.assertRaises(ValueError): m.established_offsets()
        finally:
            m.SCALAR_WRITES=orig_w; m.ZERO_BLOCKS=orig_z
    def test_well_formed_offsets_still_work(self):
        offs=m.established_offsets()
        self.assertIn(0,offs); self.assertIn(0x170,offs); self.assertNotIn(0x04,offs)
        r=m.Record(); r.init(); self.assertEqual(r.read(0x18,1),0)

if __name__=='__main__': unittest.main()
