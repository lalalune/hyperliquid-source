import importlib,importlib.util,os,sys,types,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

_bp=types.ModuleType('byte_progress'); _bp.load_registry=lambda *a,**k:{'windows':[]}
sys.modules.setdefault('byte_progress',_bp)
m=load('peer_comparisons')
class T(unittest.TestCase):
 def test_bad(self):
  reg={'windows':[{'id':'x-win','target':'node115','start':16,'end':32,'source':{'body_sha256':'a'*64}}]}
  owned=m.owned_bodies(None,'x-',registry=reg)
  self.assertEqual(owned[(16,32)]['id'],'x-win')
  owned[(16,32)]['id']='mutated'; owned[(16,32)]['source']['body_sha256']='b'*64
  self.assertEqual(reg['windows'][0]['id'],'x-win')
  again=m.owned_bodies(None,'x-',registry=reg)
  self.assertEqual(again[(16,32)]['id'],'x-win')
  self.assertEqual(again[(16,32)]['source']['body_sha256'],'a'*64)
