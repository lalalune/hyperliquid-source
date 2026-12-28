import importlib,importlib.util,os,sys,types,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
def stub(name,**attrs):
 mod=types.ModuleType(name)
 for k,v in attrs.items(): setattr(mod,k,v)
 sys.modules.setdefault(name,mod); return mod

stub('artifacts',ROOT=Path('/tmp'),check=lambda *a:None,manifest_item=lambda *a:{})
stub('elf_index',sections=lambda d:[]); stub('fde_extents',fde_extents=lambda d:(None,[],None))
m=load('abci_step_observer_logdir_115')
class T(unittest.TestCase):
 def test_bad(self):
  fdes=[{'start':10,'end':20},{'start':30,'end':40}]
  frame=m.frame_starts(fdes)
  fdes[0]['start']=0; fdes[0]['end']=5
  self.assertEqual(frame(15),(10,20))
 def test_ok(self):
  frame=m.frame_starts([{'start':30,'end':40},{'start':10,'end':20}])
  self.assertEqual(frame(35),(30,40))
  with self.assertRaises(ValueError): frame(25)
