import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import object_teardown_50170_115 as mod
class Run683(unittest.TestCase):
    def test_aliased_heap_refuses(self):
        obj = mod.empty_obj()
        s = mod.String(0x1000, 20, True)
        obj["str_228"] = s
        obj["str_c8"] = s
        with self.assertRaises(ValueError):
            mod.object_teardown(obj)
        obj2 = mod.empty_obj()
        obj2["str_228"] = mod.String(0x1000, 20, True)
        obj2["str_c8"] = mod.String(0x1000, 20, True)
        with self.assertRaises(ValueError):
            mod.object_teardown(obj2)
    def test_well_formed_control(self):
        obj = mod.empty_obj()
        obj["str_228"] = mod.String(0x1000, 20, True)
        obj["str_c8"] = mod.String(0x2000, 20, True)
        self.assertEqual(mod.object_teardown(obj),
                         [("delete", 0x1000, 21),
                          ("delete", 0x2000, 21)])
if __name__ == "__main__":
    unittest.main()
