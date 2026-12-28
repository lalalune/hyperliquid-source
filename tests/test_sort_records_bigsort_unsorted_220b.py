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

class _M: pass
stub('elf_index'); stub('fde_extents')
stub('re11_transient_storage115',Image=_M,Machine=_M,Boundary=type('Boundary',(Exception,),{}),Stream=_M,ToolError=type('ToolError',(Exception,),{}),fail=lambda m:None,put=lambda *a:None,u=lambda *a:0,addr_hash=lambda *a:0,M64=(1<<64)-1,STACK_TOP=0,IMPORT_BASE=0,BINARY=Path('x'),SHA256='0',decode=lambda c,v:{})
m=load('re11_burn_log_flush115')
class T(unittest.TestCase):
 def test_bad(self):
  recs=[(bytes([21-i]),i) for i in range(21)]
  out,big=m.sort_records(recs,frozenset())
  self.assertEqual(big,21)
  self.assertEqual([r[0] for r in out],sorted(r[0] for r in recs))
  self.assertEqual([r[0] for r in recs],[bytes([21-i]) for i in range(21)])
 def test_ok(self):
  out,big=m.sort_records([(b'b',1),(b'a',2)],frozenset())
  self.assertEqual((out,big),([(b'a',2),(b'b',1)],None))
