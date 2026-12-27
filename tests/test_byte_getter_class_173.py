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

m=load('byte_getter_51c20_115')
class Foreign:
    def __init__(self):
        self.flag=2; self.selector=0; self.vector=b"\x07"; self.default=9
class T(unittest.TestCase):
    def test_rebound_class_refused(self):
        real=m.ByteSource; m.ByteSource=Foreign
        try:
            with self.assertRaises(ValueError): m.byte_getter(Foreign())
        finally: m.ByteSource=real
    def test_well_formed_still_works(self):
        self.assertEqual(m.byte_getter(m.ByteSource(2,0,b"\x07",9)),7)
        self.assertEqual(m.byte_getter(m.ByteSource(1,0,b"\x07",9)),0)
        self.assertEqual(m.byte_getter(m.ByteSource(1,-1,b"",9)),9)

if __name__=='__main__': unittest.main()
