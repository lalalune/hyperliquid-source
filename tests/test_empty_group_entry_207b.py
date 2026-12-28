import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('pipeline_group_pass_115')
class T(unittest.TestCase):
 def test_bad(self):
  p=m.PipelineGroupPass(2,0,[bytes(16)]*8,[],[None,None])
  with self.assertRaises(ValueError): p.run()
 def test_ok(self):
  p=m.PipelineGroupPass(2,0,[bytes(16)]*8,[],[object(),object()]);self.assertEqual([c[0] for c in p.run()],[0,1])
if __name__=='__main__': unittest.main()
