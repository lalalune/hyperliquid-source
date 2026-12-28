import importlib,importlib.util,os,sys,types,unittest
from pathlib import Path
_a=types.ModuleType('artifacts');_a.ROOT=Path('/nonexistent');_a.check=lambda *x:None;_a.manifest_item=lambda *x:{};sys.modules.setdefault('artifacts',_a)
_e=types.ModuleType('elf_index');_e.sections=lambda *x:[];sys.modules.setdefault('elf_index',_e)
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('output_flags_path_115')
class T(unittest.TestCase):
 def test_nonexact_refused(self):
  for bad in ({"x":float("nan")},{"x":float("inf")},{1:"a"},{"x":(1,2)},{"x":1.5}):
   with self.assertRaises(ValueError,msg=repr(bad)): m.render(bad)
 def test_control(self):
  self.assertEqual(m.render({"a":[1,True,None,"s"]}),b'{\n  "a": [\n    1,\n    true,\n    null,\n    "s"\n  ]\n}\n')
