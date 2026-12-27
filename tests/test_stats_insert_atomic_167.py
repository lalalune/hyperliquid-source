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

m=load('stats_snapshot_insert_115')
class T(unittest.TestCase):
    def test_malformed_later_entry_leaves_node_untouched(self):
        node=m.SnapshotNode("B",{},0,100)
        node.entries={b"old":9}; node.fields["bound"]=3; node.fields["flag"]=0
        with self.assertRaises(ValueError):
            m.insert(node,0,100,0,[(b"5#k",b"1"),(b"5#bad",b"xyz")])
        self.assertEqual(node.entries,{b"old":9})
        self.assertEqual(node.fields["bound"],3)
        self.assertEqual(node.fields["flag"],0)
        self.assertFalse(node.released)
    def test_ordinary_insert_still_rebuilds(self):
        node=m.SnapshotNode("B",{},0,100)
        m.insert(node,0,100,0,[(b"5#k",b"1")])
        self.assertEqual(node.entries,{b"k":1})
        self.assertEqual(node.fields["bound"],5)

if __name__=='__main__': unittest.main()
