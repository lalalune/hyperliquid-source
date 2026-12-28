import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import record_copy_4fce0_115 as mod
class Run685(unittest.TestCase):
    def test_non_id_destination_text_refuses(self):
        for bad in (True, 12345, ["alloc0"], {"x": 1}, ""):
            dest = {"field32": 0, "field16": 0, "text": bad}
            src = {"field32": 1, "field16": 2, "text": None}
            with self.assertRaises(ValueError):
                mod.copy_record(dest, src, {"strings": {}, "freed": set()})
            self.assertEqual(dest, {"field32": 0, "field16": 0, "text": bad})
    def test_well_formed_control(self):
        dest = {"field32": 0, "field16": 0, "text": "alloc-old"}
        src = {"field32": 1, "field16": 2, "text": None}
        tracker = {"strings": {"alloc-old": "x"}, "freed": set()}
        self.assertEqual(mod.copy_record(dest, src, tracker),
                         {"dropped_old": "alloc-old", "freed": []})
        self.assertIsNone(dest["text"])
if __name__ == "__main__":
    unittest.main()
