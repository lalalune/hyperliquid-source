import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m = load('holder_teardown_511b0_115')
def rec():
    return {"inline_items": [], "heap_items": [], "inline_count": 0,
            "ptrs_inline": [0x1234], "ptrs_heap": [], "ptr_count": 1}
def holder(records):
    h = m.empty_holder(); h["records"] = records; return h
class T(unittest.TestCase):
    def test_bad(self):
        r = rec()
        with self.assertRaises(ValueError):
            m.teardown_holder(holder([r, r]))
        self.assertEqual(r["ptr_count"], 1)
    def test_ok(self):
        r1, r2 = rec(), rec()
        events = m.teardown_holder(holder([r1, r2]))
        self.assertEqual(events.count(("delete", 0x1234, 0x290)), 2)
        self.assertEqual((r1["ptr_count"], r2["ptr_count"]), (0, 0))
