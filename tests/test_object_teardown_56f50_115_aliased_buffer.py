import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import object_teardown_56f50_115 as mod
class Run685(unittest.TestCase):
    def _obj(self, **over):
        free = lambda: {"begin": False}
        reset = lambda: {"begin": False, "end_differs": False}
        obj = {"ptr_1f0": None, "flag_148": False, "buf_198": reset(),
               "records": [], "record_array": free(), "flag_c8": False,
               "buf_118": reset(), "buf_98": free(), "buf_80": free(),
               "strvec_68": [], "buf_68": free(), "buf_50": free(),
               "elems_38": [], "buf_38": free(), "elems_08": [],
               "buf_08": free()}
        obj.update(over)
        return obj
    def _record(self, count_strings):
        return {"elem_210": None, "count_strings": count_strings,
                "strvec": [], "strvec_buf": {"begin": False},
                "flag_00": False,
                "buf_50": {"begin": False, "end_differs": False}}
    def test_aliased_buffer_and_reverse_label(self):
        shared = {"begin": True, "size": 0x40}
        with self.assertRaises(ValueError):
            mod.teardown(self._obj(buf_98=shared, buf_80=shared))
        rec = self._record([("a", 10), ("b", 20)])
        ops = mod.teardown(self._obj(records=[rec]))
        disposes = [o for o in ops if o[0] == "dispose_string"]
        self.assertEqual(disposes,
                         [("dispose_string", "record0+0x1f0[1]", "sized", 21),
                          ("dispose_string", "record0+0x1f0[0]", "sized", 11)])
    def test_well_formed_control(self):
        ops = mod.teardown(self._obj(
            buf_98={"begin": True, "size": 0x40},
            buf_80={"begin": True, "size": 0x40},
            records=[self._record([("a", 10)])]))
        self.assertIn(("free_buffer", "obj+0x98", 0x40), ops)
        self.assertIn(("free_buffer", "obj+0x80", 0x40), ops)
        self.assertIn(("dispose_string", "record0+0x1f0[0]", "sized", 11),
                      ops)
if __name__ == "__main__":
    unittest.main()
