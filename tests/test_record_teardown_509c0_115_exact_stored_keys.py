import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import record_teardown_509c0_115 as mod

class Spell(str):
    def __hash__(self):
        return hash(str(self))
    def __eq__(self, other):
        return True

def respell(obj, field, value):
    del obj.__dict__[field]
    obj.__dict__[Spell(field)] = value

class ExactStoredKeys(unittest.TestCase):
    def test_respelled_flag_refuses(self):
        rec = mod.Record("r", flag=0, buffer_80="buf")
        respell(rec, "flag", 1)
        with self.assertRaises(ValueError):
            mod.teardown_record(rec)
    def test_exact_flag_control(self):
        rec = mod.Record("r", flag=1, buffer_80="buf")
        self.assertEqual(mod.teardown_record(rec),
                         [("condition_variable", "destroy"),
                          ("delete_array", 0x80, "buf")])
if __name__ == "__main__":
    unittest.main()
