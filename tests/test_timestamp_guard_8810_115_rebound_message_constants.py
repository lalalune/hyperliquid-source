import importlib.util, os, pathlib, unittest
TOOL = "timestamp_guard_8810_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def _call():
    return m.timestamp_guard(None, object(),
                             lambda obj: {"field_0x28": object()},
                             lambda obj: "cf", [])

class T(unittest.TestCase):
    def test_rebound_message_constants_do_not_rewrite(self):
        saved = (m.PREFIX, m.SUFFIX)
        m.PREFIX, m.SUFFIX = "HACKED ", "!"
        try:
            st = _call()
        finally:
            m.PREFIX, m.SUFFIX = saved
        self.assertEqual(st.msg, "cannot call this method on column family cf that enables timestamp")
    def test_control(self):
        st = _call()
        self.assertEqual((st.code, st.msg), (4, "cannot call this method on column family cf that enables timestamp"))
        ok = m.timestamp_guard(None, object(), lambda obj: {"field_0x28": None},
                               lambda obj: "cf", [])
        self.assertEqual((ok.code, ok.msg), (0, None))

if __name__ == "__main__":
    unittest.main()
