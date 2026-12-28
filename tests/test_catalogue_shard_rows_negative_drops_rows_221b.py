import importlib,importlib.util,os,sys,types,unittest
from pathlib import Path
_b=types.ModuleType('byte_progress');_b.fraction=lambda *x:'';_b.load_coverage=lambda *x:{};_b.summarize=lambda *x:{};sys.modules.setdefault('byte_progress',_b)
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('catalogue')
class T(unittest.TestCase):
 def test_nonpositive_refused(self):
  for bad in (-2,0,True,1.5):
   with self.assertRaises(ValueError,msg=repr(bad)): m.published_data_shards([{"a":1}],shard_rows=bad)
 def test_control(self):
  files=m.published_data_shards([{"a":1},{"a":2},{"a":3}],shard_rows=2)
  self.assertEqual(len(files),3)
  idx=[v for k,v in files.items() if k.endswith("index.json") or "data-coverage" in k]
  self.assertTrue(any("01.json" in v and "02.json" in v for v in files.values()))
