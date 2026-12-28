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
stub('fde_extents',fde_extents=lambda d:(None,[],None))
stub('freeze_snapshot_115',read_va=lambda *a:b'',fixed=lambda *a:None,rip_target=lambda *a:0,relative_relocations=lambda d:{},text=lambda d:(0,b''),frame=lambda *a:0)
m=load('join_initial_state_await_115')
import json
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.render({'name':'bad\ud800'})
  with self.assertRaises(ValueError): m.render({'outer':{'bad\udfff':1}})
 def test_ok(self):
  out=m.render({'name':'caf\u00e9','n':3})
  self.assertEqual(json.loads(out),{'name':'caf\u00e9','n':3})
