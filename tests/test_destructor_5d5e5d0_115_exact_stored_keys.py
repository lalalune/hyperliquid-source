import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import destructor_5d5e5d0_115 as mod

class Spell(str):
    def __hash__(self):
        return hash(str(self))
    def __eq__(self, other):
        return True

def respell(obj, field, value):
    del obj.__dict__[field]
    obj.__dict__[Spell(field)] = value

class ExactStoredKeys(unittest.TestCase):
    def _obj(self, field):
        return {"trees": {off: None for off in mod.TREE_OFFSETS},
                "strings": {off: field if off == mod.STRING_OFFSETS[-1]
                            else mod.StringField("inline")
                            for off in mod.STRING_OFFSETS}}
    def test_respelled_kind_refuses(self):
        field = mod.StringField("inline", 5)
        respell(field, "kind", "heap")
        with self.assertRaises(ValueError):
            mod.destroy_object(self._obj(field))
    def test_exact_control(self):
        field = mod.StringField("heap", 5)
        self.assertIn(("delete-string", "%#x" % mod.STRING_OFFSETS[-1], 6),
                      mod.destroy_object(self._obj(field)))
if __name__ == "__main__":
    unittest.main()
