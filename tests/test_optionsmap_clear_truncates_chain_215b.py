import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('registry_find_115')
class T(unittest.TestCase):
    def test_bad(self):
        mp=m.OptionsMap(); refs=[]
        for k in ('a','b','c'):
            r=mp.index(k); r.set(k.upper()); refs.append(r)
        mp.clear()
        self.assertEqual([r.get() for r in refs],[None,None,None])
    def test_ok(self):
        mp=m.OptionsMap(); mp.index('a').set('A'); mp.clear()
        self.assertEqual(len(mp),0); self.assertIsNone(mp.find('a'))
        mp.index('a').set('Z'); self.assertEqual(mp.find('a'),'Z')
