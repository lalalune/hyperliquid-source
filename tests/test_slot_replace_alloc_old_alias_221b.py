import sys,unittest
from pathlib import Path
import importlib,importlib.util,os
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('slot_replace_4cc80_115')
class T(unittest.TestCase):
 def test_bad(self):
  old=m.Node();slot=[old];hooks=m.RecordingHooks();hooks.alloc=lambda size:old
  with self.assertRaises(ValueError):m.slot_replace(object(),m.Key(1),1,2,slot,hooks)
  self.assertIs(slot[0],old);self.assertEqual([e[0] for e in hooks.events],[])
 def test_ok(self):
  old=m.Node();slot=[old];hooks=m.RecordingHooks()
  m.slot_replace(object(),m.Key(1),1,2,slot,hooks)
  self.assertIsNot(slot[0],old);self.assertIn(('release',old),hooks.events)
