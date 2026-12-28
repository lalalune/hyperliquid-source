import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import object_destructor_pair_115 as mod
class Run684(unittest.TestCase):
    def test_second_deleting_destroy_refuses(self):
        obj = mod.Object(array="arr", member="mem")
        events = []
        hook = lambda mem, e: e.append(("hook", mem))
        mod.deleting_destroy(obj, events, hook)
        before = list(events)
        with self.assertRaises(ValueError):
            mod.deleting_destroy(obj, events, hook)
        self.assertEqual(events, before)
    def test_well_formed_control(self):
        obj = mod.Object(array="arr", member="mem")
        events = []
        mod.deleting_destroy(obj, events, lambda mem, e: e.append(("hook", mem)))
        self.assertEqual([e[0] for e in events],
                         ["member_destroy", "hook", "delete_array",
                          "sized_delete_self"])
        self.assertTrue(obj.freed)
if __name__ == "__main__":
    unittest.main()
