import importlib, importlib.util, os, sys
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    override = os.environ.get('MODULE_PATH')
    if override:
        sys.path.insert(0, str(Path(override).parent))
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    sys.path.insert(0, str(root/'tools'))
    return importlib.import_module(name)
import unittest

m=load('downward_group_scan_115')
def group(): return {"pointers":[{"size_field":0x100}]}
class T(unittest.TestCase):
    def test_rebound_refused(self):
        orig=m._MASK64; m._MASK64=0xFF
        try:
            with self.assertRaises(ValueError): m.leaf_sum(group())
        finally: m._MASK64=orig
    def test_pinned_still_works(self):
        self.assertEqual(m.leaf_sum(group()),0x100)
        self.assertEqual(m.leaf_sum({"pointers":[None]}),0)

if __name__=='__main__': unittest.main()
