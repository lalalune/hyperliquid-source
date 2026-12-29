import importlib.util, os, pathlib, unittest
TOOL = "tablecache_tombstone_consumers_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        with self.assertRaises(ValueError):
            m.Fragment(0, 10, [-1], [b"k"])
    def test_control(self):
        frag = m.Fragment(0, 10, [5], [b"k"])
        it = m.FragmentedTombstoneIterator([frag], 10)
        self.assertEqual(it.max_covering_seqnum(5)[0], 5)

if __name__ == "__main__":
    unittest.main()
