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

stub('elf_index',sections=lambda d:[]); stub('fde_extents',fde_extents=lambda d:(None,[],None))
m=load('tokio_waker_table')
import tempfile
def _records():
 return {'raw_waker_vtable':{'fields':[{'field':f,'body_bytes':4} for f in ('clone','wake','wake_by_ref','drop')]},
         'wake_path':{'consume_bytes':4,'driver_wake_bytes':4},'allocation':{'destroy_bytes':4}}
class T(unittest.TestCase):
 def _setup(self,td):
  root=Path(td); (root/'hl-node').write_bytes(b'bin')
  packet=root/'packet'; packet.mkdir(); (packet/'records.json').write_text('old\n'); (packet/'stale.txt').write_text('stale')
  m.TARGET=root/'hl-node'; m.PACKET=packet; m.analyze=lambda data:_records()
  return packet
 def test_bad(self):
  with tempfile.TemporaryDirectory() as td:
   packet=self._setup(td)
   def boom(start,size): raise RuntimeError('objdump failed')
   m.objdump=boom
   with self.assertRaises(RuntimeError): m.generate()
   self.assertEqual((packet/'records.json').read_text(),'old\n')
 def test_ok(self):
  with tempfile.TemporaryDirectory() as td:
   packet=self._setup(td); m.objdump=lambda s,z:b'dump'
   m.generate()
   manifest=(packet/'MANIFEST.sha256').read_text()
   self.assertIn('records.json',manifest); self.assertNotIn('stale.txt',manifest)
   self.assertTrue((packet/'clone.objdump.txt').exists())
