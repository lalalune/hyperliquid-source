import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

import json,tempfile
from pathlib import Path
m=load('byte_windows_io')
def run():
 with tempfile.TemporaryDirectory() as d:
  root=Path(d);(root/"research").mkdir()
  p=root/"research/byte-windows.json";p.write_text(json.dumps({"windows":[{"id":"a"}]}))
  m.replace_windows(root,{"a":{"id":"a","x":1}})
  return json.loads(p.read_text())
class T(unittest.TestCase):
 def test_rebound_refused(self):
  orig=m.REGISTRY;m.REGISTRY="elsewhere.json"
  try:
   with self.assertRaises(ValueError):run()
  finally:m.REGISTRY=orig
 def test_pinned_still_works(self):self.assertEqual(run()["windows"][0]["x"],1)

if __name__=='__main__':unittest.main()
