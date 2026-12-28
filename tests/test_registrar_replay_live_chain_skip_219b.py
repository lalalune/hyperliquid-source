import importlib,importlib.util,os,sys,types,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

m=load('registrar_map_115')
class T(unittest.TestCase):
 def _map(self):
  mem=m.Memory(); reg,_,_=m.static_init(mem)
  a,b=0x2000000,0x2001000
  na=m.RegistrarNode(mem,a,'liba','ca'); nb=m.RegistrarNode(mem,b,'libb','cb')
  na.nxt=b; reg._set(m.MAP_BEFORE_BEGIN,a); reg._set(m.MAP_ELEMENT_COUNT,2)
  return mem,reg,a
 def test_bad(self):
  mem,reg,a=self._map(); calls=[]
  def add(name,creator):
   calls.append(name)
   if name=='liba': mem.put(a,m.NODE_NXT,None)  # callback unlinks current node
  visited=m.ctor_replay(reg,add)
  self.assertEqual(calls,['liba','libb'])
  self.assertEqual([n for n,_ in visited],['liba','libb'])
 def test_ok(self):
  mem,reg,a=self._map(); calls=[]
  m.ctor_replay(reg,lambda n,c:calls.append((n,c)))
  self.assertEqual(calls,[('liba','ca'),('libb','cb')])
