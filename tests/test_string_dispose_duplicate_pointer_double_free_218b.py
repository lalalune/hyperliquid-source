import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m = load('string_dispose_50740_115')
class T(unittest.TestCase):
    def _record(self, p80, p60):
        return m.Record({0x80: m.StringField(p80, 3, False),
                         0x60: m.StringField(p60, 5, False),
                         0x20: m.StringField(None, 0, True),
                         0x00: m.StringField(None, 0, True)})
    def test_bad(self):
        with self.assertRaises(ValueError):
            m.dispose_record_strings(self._record('buf', 'buf'))
    def test_ok(self):
        self.assertEqual(m.dispose_record_strings(self._record('a', 'b')),
                         [('a', 4), ('b', 6)])
