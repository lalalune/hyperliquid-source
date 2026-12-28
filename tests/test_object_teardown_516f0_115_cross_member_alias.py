import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "object_teardown_516f0_115", tools / "object_teardown_516f0_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CrossMemberAliasTest(unittest.TestCase):
    def test_same_pointer_two_members_refuses(self):
        m = _load()
        obj = m.empty_obj()
        obj["str_160"] = m.String(0x1000, 15, True)
        obj["buf_f8"] = (0x1000, 0x1010)
        with self.assertRaises(ValueError):
            m.object_teardown(obj)
        obj = m.empty_obj()
        obj["str_138"] = m.String(0x2000, 15, True)
        obj["list_a8"] = m.Node(0x2000, 7)
        with self.assertRaises(ValueError):
            m.object_teardown(obj)

    def test_distinct_pointers_control(self):
        m = _load()
        obj = m.empty_obj()
        obj["str_160"] = m.String(0x1000, 15, True)
        obj["buf_f8"] = (0x2000, 0x2010)
        self.assertEqual(m.object_teardown(obj),
                         [("delete", 0x1000, 16),
                          ("delete", 0x2000, 16)])


if __name__ == "__main__":
    unittest.main()
