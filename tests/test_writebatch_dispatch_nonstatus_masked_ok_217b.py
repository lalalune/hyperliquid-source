import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m = load('writebatch_ops_115')
import unittest

class T(unittest.TestCase):
    def test_bad(self):
        with self.assertRaises(ValueError):
            m.run_operation('put', m.Status(), m.CfResolve(), b'k', b'v',
                            dispatch=lambda *a: None)
    def test_ok(self):
        out, batch, record, path = m.run_operation(
            'put', m.Status(), m.CfResolve(), b'k', b'v',
            dispatch=lambda *a: m.Status(m.OK))
        self.assertTrue(out.ok)
        self.assertEqual(batch.count, 1)
