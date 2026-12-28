import importlib.util, pathlib, unittest
TOOL = "object_teardown_56f50_115"
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def _rec():
    return {"elem_210": None, "count_strings": [], "strvec": [],
            "strvec_buf": {"begin": False}, "flag_00": False,
            "buf_50": {"begin": False, "end_differs": False}}

def _obj():
    return {"ptr_1f0": None, "flag_148": False,
            "buf_198": {"begin": False, "end_differs": False},
            "records": [_rec(), _rec()],
            "record_array": {"begin": True, "size": 2 * 0x218},
            "flag_c8": False,
            "buf_118": {"begin": False, "end_differs": False},
            "buf_98": {"begin": False}, "buf_80": {"begin": False},
            "strvec_68": [("a", None), ("b", None)],
            "buf_68": {"begin": True, "size": 2 * 0x28},
            "buf_50": {"begin": False},
            "elems_38": [], "buf_38": {"begin": False},
            "elems_08": [(("a", None), ("b", None))],
            "buf_08": {"begin": True, "size": 0x40}}

class T(unittest.TestCase):
    def test_buffer_below_element_span_refused(self):
        for key, size in (("record_array", 0), ("record_array", 0x218),
                          ("buf_68", 0x10), ("buf_08", 0x10)):
            obj = _obj(); obj[key] = {"begin": True, "size": size}
            with self.assertRaises(ValueError):
                m.teardown(obj)
        obj = _obj()
        obj["records"][0]["strvec"] = [("a", None)]
        obj["records"][0]["strvec_buf"] = {"begin": True, "size": 0x10}
        with self.assertRaises(ValueError):
            m.teardown(obj)

    def test_exact_span_still_tears_down(self):
        ops = m.teardown(_obj())
        self.assertIn(("free_buffer", "obj+0x130", 2 * 0x218), ops)
        self.assertIn(("tail_free_buffer", "obj+0x08", 0x40), ops)

if __name__ == "__main__":
    unittest.main()
