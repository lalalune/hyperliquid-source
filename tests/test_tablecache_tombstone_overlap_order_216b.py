import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m = load('tablecache_tombstone_consumers_115')
class T(unittest.TestCase):
    def test_bad(self):
        low = m.Fragment(0, 100, [5], [b'low'])
        high = m.Fragment(0, 100, [9, 7], [b'high', b'mid'])
        it = m.FragmentedTombstoneIterator([low, high], 10)
        self.assertEqual(it.max_covering_seqnum(50), (9, 0, high))
        self.assertEqual(it.covering_key_entry(), b'high')
    def test_ok(self):
        frag = m.Fragment(0, 100, [9, 7], [b'high', b'mid'])
        it = m.FragmentedTombstoneIterator([frag], 8)
        self.assertEqual(it.max_covering_seqnum(50), (7, 1, frag))
        self.assertEqual(it.covering_key_entry(), b'mid')
