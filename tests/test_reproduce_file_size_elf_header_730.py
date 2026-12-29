import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('reproduce')
def inv(size):
 return {'file_size':size,'elf_type':'DYN (PIE)','machine':'x86-64','entry':'0x1000','sections':{'.text':16},'has_symtab':False,'debug_sections':[],'git_build_stamps':[],'rustc_commits':[],'source_roots':[],'first_party_crates':{},'first_party_files':{},'vendored_crates':{},'forked_crates':{},'std_deps':{},'registry_crates':{}}
class T(unittest.TestCase):
 def test_sub_header_file_size_refused(self):
  for size in (0,1,63):
   with self.assertRaises(ValueError): m.validate_inventory(inv(size),'test')
 def test_ok(self):
  self.assertEqual(m.validate_inventory(inv(64),'test')['file_size'],64)
if __name__=='__main__': unittest.main()
