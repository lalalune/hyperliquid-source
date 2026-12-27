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

m=load('arena_snapshot_refresh_5f07200_115')
class T(unittest.TestCase):
    def test_rebound_copies_are_refused(self):
        obj=bytearray(m.OBJECT_MIN_SIZE); obj[m.MEMBER_COUNTER]=7
        saved=m.COPIES; m.COPIES=((m.SNAP_COUNTER,m.MEMBER_COUNTER),)
        try:
            with self.assertRaises(ValueError): m.snapshot_refresh(obj)
        finally: m.COPIES=saved
        self.assertEqual(obj[m.MEMBER_COUNTER],7)
    def test_ordinary_refresh_still_copies(self):
        obj=bytearray(m.OBJECT_MIN_SIZE); obj[m.MEMBER_COUNTER]=7
        m.snapshot_refresh(obj)
        self.assertEqual(obj[m.SNAP_COUNTER],7)

if __name__=='__main__': unittest.main()
