import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m = load('check_cf_paths_supported115')
class T(unittest.TestCase):
    def test_bad(self):
        db = {'db_paths_count': 1}
        cf = {'compaction_style': -1, 'cf_paths_count': 2}
        self.assertEqual(m._failing_check(db, cf), 1)
        self.assertFalse(m.check_cf_paths_supported(db, cf).is_ok())
    def test_ok(self):
        db = {'db_paths_count': 1}
        self.assertTrue(m.check_cf_paths_supported(
            db, {'compaction_style': 1, 'cf_paths_count': 2}).is_ok())
        self.assertTrue(m.check_cf_paths_supported(
            db, {'compaction_style': 2, 'cf_paths_count': 1}).is_ok())
        self.assertFalse(m.check_cf_paths_supported(
            db, {'compaction_style': 2, 'cf_paths_count': 2}).is_ok())
