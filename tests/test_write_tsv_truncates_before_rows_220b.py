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

stub('elf_index',sections=lambda d:[]); stub('fde_extents',fde_extents=lambda d:(None,[],None),uleb=lambda *a:0)
m=load('abci_snapshot_handoff115')
import tempfile
class T(unittest.TestCase):
 def test_bad(self):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/'out.tsv'; p.write_text('previous\n')
   def rows():
    yield ('a','1')
    raise RuntimeError('row source failed')
   with self.assertRaises(RuntimeError): m.write_tsv(p,('k','v'),rows())
   self.assertEqual(p.read_text(),'previous\n')
 def test_ok(self):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/'out.tsv'; m.write_tsv(p,('k','v'),[('a','1'),('b','2')])
   self.assertEqual(p.read_text(),'k\tv\na\t1\nb\t2\n')
