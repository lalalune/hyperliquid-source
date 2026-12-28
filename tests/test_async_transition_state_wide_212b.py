import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('async_value_transition_2f550_115')
class T(unittest.TestCase):
 def test_bad(self):
  ev=[]
  with self.assertRaises(ValueError): m.transition(m.Env(value=0.0,state=256),lambda e,a,ev:1,None,ev)
  self.assertEqual(ev,[])
  with self.assertRaises(ValueError): m.transition(m.Env(state=3),lambda e,a,ev:256,None,[])
 def test_ok(self):
  env=m.Env(value=0.0,state=0); self.assertEqual(m.transition(env,lambda e,a,ev:1,None,[]),('returned',0)); self.assertEqual(env.state,1)
  env=m.Env(state=3); self.assertEqual(m.transition(env,lambda e,a,ev:1,None,[]),('returned',1)); self.assertEqual(env.state,3)
if __name__=='__main__': unittest.main()
