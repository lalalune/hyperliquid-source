import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('block_step_sampler_state_115')
class T(unittest.TestCase):
    def test_bad(self):
        fdes=[{'start':0x1000,'end':0x1010},{'start':0x2000,'end':0x2010}]
        frame=m.frame_starts(fdes)
        fdes[0]['end']=0x2005
        self.assertEqual(frame(0x1005),(0x1000,0x1010))
        with self.assertRaises(ValueError):
            frame(0x1500)
    def test_ok(self):
        frame=m.frame_starts([{'start':0x2000,'end':0x2010},{'start':0x1000,'end':0x1010}])
        self.assertEqual(frame(0x2005),(0x2000,0x2010))
        with self.assertRaises(ValueError):
            frame(0x1500)
