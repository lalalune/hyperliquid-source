import tempfile, unittest
from pathlib import Path
import os,sys;sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from _load import load
mod = load("packet_files")
class T(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); base = Path(self.tmp.name)
        self.root = base / "repo"; self.root.mkdir()
        (self.root / "inside.txt").write_bytes(b"inside")
        (base / "outside.txt").write_bytes(b"outside")
        self.old = mod.ROOT; mod.ROOT = self.root; mod._cache.clear()
    def tearDown(self):
        mod.ROOT = self.old; mod._cache.clear(); self.tmp.cleanup()
    def test_inside_reads(self):
        self.assertEqual(mod._read("inside.txt"), b"inside")
    def test_dotdot_refused(self):
        with self.assertRaises(ValueError): mod._read("../outside.txt")
    def test_absolute_refused(self):
        with self.assertRaises(ValueError):
            mod._read(str(Path(self.tmp.name) / "outside.txt"))
if __name__ == "__main__": unittest.main()
