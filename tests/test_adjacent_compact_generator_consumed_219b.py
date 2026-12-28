import importlib,importlib.util,os,sys,types,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

for _n,_a in (('elf_index',{'sections':lambda d:[]}),('fde_extents',{'eh_frame_records':lambda *a,**k:[]})):
 _mod=types.ModuleType(_n)
 for _k,_v in _a.items(): setattr(_mod,_k,_v)
 sys.modules.setdefault(_n,_mod)
m=load('node115_adjacent_key_last')
def row(k,p): return bytes([k])*20+bytes([p])*12
class T(unittest.TestCase):
 def test_bad(self):
  rows=[row(1,1),row(1,2),row(2,3)]
  self.assertEqual(m.compact_model(iter(rows)),[row(1,2),row(2,3)])
  mem,n=m.byte_walk_model(iter(rows))
  self.assertEqual(mem[:n],[row(1,2),row(2,3)])
 def test_ok(self):
  rows=[row(1,1),row(2,2),row(1,3)]
  self.assertEqual(m.compact_model(rows),rows)
