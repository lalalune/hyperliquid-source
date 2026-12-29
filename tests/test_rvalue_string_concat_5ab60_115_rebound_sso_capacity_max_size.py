import importlib.util, os, pathlib, unittest
TOOL = "rvalue_string_concat_5ab60_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_sso_capacity_and_max_size_move_limits(self):
        lhs = {"bytes": b"a" * 10, "capacity": 0, "sso": True}
        rhs = {"bytes": b"b" * 10, "capacity": 0, "sso": True}
        orig_sso, orig_max = m.SSO_CAPACITY, m.MAX_SIZE
        m.SSO_CAPACITY = 100
        m.MAX_SIZE = 1
        try:
            self.assertEqual(m.capacity(dict(lhs)), 15)
            result, path, lhs_after, rhs_after = m.concat(lhs, rhs)
        finally:
            m.SSO_CAPACITY, m.MAX_SIZE = orig_sso, orig_max
        self.assertEqual(path, "append")
        self.assertEqual(result["bytes"], b"a" * 10 + b"b" * 10)
        self.assertEqual(lhs_after["bytes"], b"")
    def test_well_formed_control(self):
        lhs = m.make_string(b"abc")
        rhs = m.make_string(b"def")
        result, path, lhs_after, rhs_after = m.concat(lhs, rhs)
        self.assertEqual((result["bytes"], path), (b"abcdef", "append"))
        self.assertEqual(m.capacity(lhs), 15)
