import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('record_init_515b0_115')
class T(unittest.TestCase):
 def test_size_covers_highest_write(self):
  self.assertGreaterEqual(m.SIZE_BYTES,m.MIN_SIZE)
  self.assertGreater(max(m.established_offsets()),0)
  self.assertGreaterEqual(m.SIZE_BYTES,max(m.established_offsets())+1)
 def test_ok(self):
  r=m.Record(); r.init(); self.assertEqual(r.read(0x170,1),0)
if __name__=='__main__': unittest.main()
