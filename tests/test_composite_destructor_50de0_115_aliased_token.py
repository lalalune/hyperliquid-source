import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import composite_destructor_50de0_115 as mod
class Run683(unittest.TestCase):
    def test_duplicate_tokens_refuse(self):
        obj = mod.CompositeObject("o", ptr_first=["p", "p"],
                                  ptr_first_count=2)
        with self.assertRaises(mod.DestructorError):
            mod.destroy_composite(obj)
        e1 = mod.Element("e1", ("heap", "sp", 10))
        e2 = mod.Element("e2", ("heap", "sp", 10))
        obj2 = mod.CompositeObject("o2", elem_first=[e1, e2],
                                   elem_first_count=2)
        with self.assertRaises(mod.DestructorError):
            mod.destroy_composite(obj2)
    def test_well_formed_control(self):
        obj = mod.CompositeObject("o", ptr_first=["p", "q"],
                                  ptr_first_count=2)
        events = mod.destroy_composite(obj)
        self.assertEqual([e for e in events if e[0] == "destroy"],
                         [("destroy", "q"), ("destroy", "p")]
                         if events.index(("destroy", "q"))
                         < events.index(("destroy", "p"))
                         else [("destroy", "p"), ("destroy", "q")])
if __name__ == "__main__":
    unittest.main()
