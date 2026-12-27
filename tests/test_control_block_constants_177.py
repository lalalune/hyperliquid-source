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

m=load('control_block_9520_115')
class T(unittest.TestCase):
    def test_rebound_refused(self):
        for name,bad in [("COUNT_MASK",0xFF),("VTABLE_ADDRESS",0x1234),("BLOCK_SIZE",0x99)]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError):
                    m.make_control_block([None],m.Target(0))
            finally: setattr(m,name,orig)
    def test_pinned_still_works(self):
        out=[None]; t=m.Target(0xFFFFFFFF)
        m.make_control_block(out,t)
        self.assertEqual(t.use_count,0)
        self.assertEqual(m.delete_control_block(out[0]),0x10)

if __name__=='__main__': unittest.main()
