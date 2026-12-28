import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "mockfs_group_115", tools / "mockfs_group_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class StoredRecordRevalidatedTest(unittest.TestCase):
    def test_surrogate_stored_name_refuses_register_and_size(self):
        m = _load()
        v = m.GroupVector()
        v.register("ok", 0x90, 0x1000, 1)
        v.groups[0].name = "\ud800"
        with self.assertRaises(ValueError):
            v.register("x", 0x90, 0x1000, 1)
        with self.assertRaises(ValueError):
            v.size

    def test_valid_vector_control(self):
        m = _load()
        v = m.GroupVector()
        v.register("ok", 0x90, 0x1000, 1)
        v.register("x", 0x90, 0x1000, 1)
        self.assertEqual(v.size, 2)


if __name__ == "__main__":
    unittest.main()
