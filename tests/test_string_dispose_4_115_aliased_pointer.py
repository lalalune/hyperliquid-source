import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import string_dispose_4_115 as mod
class Run685(unittest.TestCase):
    def test_aliased_heap_pointer_refuses(self):
        f = lambda p, c, i=False: mod.StringField(p, c, i)
        rec = mod.Record({0xF8: f("buf", 10), 0xD8: f("buf", 10),
                          0x48: f("other", 3), 0x28: f("buf", 99)})
        with self.assertRaises(ValueError):
            mod.dispose_record_strings(rec)
    def test_well_formed_control(self):
        f = lambda p, c, i=False: mod.StringField(p, c, i)
        rec = mod.Record({0xF8: f("buf", 10, True), 0xD8: f("buf", 10),
                          0x48: f("x", 1, True), 0x28: f("y", 2)})
        self.assertEqual(mod.dispose_record_strings(rec),
                         [("buf", 11), ("y", 3)])
if __name__ == "__main__":
    unittest.main()
