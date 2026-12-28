import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m = load('composite_teardown_51010_115')
class T(unittest.TestCase):
    def _obj(self):
        return m.CompositeObject(member='mem', second=[m.StringField('s1', 3)],
                                 second_buffer_size=48, ptr_begin='pb',
                                 ptr_end='pe', ptr_cap_size=16)
    def test_bad(self):
        obj = self._obj()
        first = m.teardown_composite(obj)
        self.assertIn(('delete', 'mem', 0x290), first)
        self.assertEqual(m.teardown_composite(obj), [])
    def test_ok(self):
        events = m.teardown_composite(self._obj())
        self.assertEqual(events[0], ('destroy', 'mem'))
        self.assertIn(('delete', 's1', 4), events)
        self.assertIn(('tail_delete', 'pb', 16), events)
