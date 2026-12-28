import importlib,importlib.util,os,sys,types,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

m=load('registry_find_sibling_115')
class T(unittest.TestCase):
 def test_bad(self):
  mp=m.OptionsMap()
  for k in ('a','b','c'): mp.index(k).set(k.upper())
  self.assertEqual(mp.find('b'),'B')
  nodes=list(mp._nodes()); self.assertEqual(len(nodes),3)
  mp.clear()
  self.assertEqual(len(mp),0); self.assertIsNone(mp.find('a'))
  self.assertTrue(all(n.key is None and n.value is None and n.next is None for n in nodes))
  mp.index('d').set('D'); self.assertEqual(mp.find('d'),'D')
