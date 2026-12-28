import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import destructor_5d55110_115 as mod
class Run686(unittest.TestCase):
    def _obj(self, strings=None, inline_list=None):
        s = {o: mod.StringField("inline") for o in mod.STRING_OFFSETS}
        if strings: s.update(strings)
        return {"teardown_list": None, "inline_list": inline_list, "strings": s}
    def test_shadowed_delete_size_not_called(self):
        f = mod.StringField("inline"); f.delete_size = lambda: 777
        self.assertEqual(mod.destroy_object(self._obj({0: f})), [])
        top = mod.StringField("inline")
        evil = mod.StringField("inline")
        def cb():
            top.kind = "heap"; top.capacity = 9999; return None
        evil.delete_size = cb
        out = mod.destroy_object(self._obj({0: top}, mod.Node("n", str_b=evil)))
        self.assertEqual(out, [("delete-node", "n", 96)])
        self.assertEqual(top.kind, "inline")
    def test_well_formed_control(self):
        out = mod.destroy_object(self._obj({0: mod.StringField("heap", 10)}))
        self.assertEqual(out, [("delete-string", "0x0", 11)])
if __name__ == "__main__":
    unittest.main()
