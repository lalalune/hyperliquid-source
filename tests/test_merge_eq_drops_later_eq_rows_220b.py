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

class _TM: pass
stub('re16_state_materialize115',BINARY=Path('x'),SHA256='0',M64=(1<<64)-1,ToolError=type('ToolError',(Exception,),{}),Boundary=type('Boundary',(Exception,),{}),fail=lambda m:(_ for _ in ()).throw(ValueError(m)),decode=lambda c,v:{},ENTRY_SP=0x8000,SAVED_REGS=[],SAVED=[],STACK_TOP=0x9000,TraceMachine=_TM)
m=load('re16_path_loader115')
class T(unittest.TestCase):
 def test_bad(self):
  got={'calls':[('resolve',1),('rmp_load',2)]}
  fake=types.SimpleNamespace(eq_rows=[('eq_nocase',10,3,4),('eq_nocase',20,5,6)])
  m.merge_eq(fake,got)
  self.assertEqual(got['calls'],[('resolve',1),('eq_nocase',10,3,4),('eq_nocase',20,5,6),('rmp_load',2)])
 def test_ok(self):
  got={'calls':[('resolve',1),('rmp_load',2)]}
  m.merge_eq(types.SimpleNamespace(eq_rows=[('eq_nocase',10,3,4)]),got)
  self.assertEqual(got['calls'],[('resolve',1),('eq_nocase',10,3,4),('rmp_load',2)])
