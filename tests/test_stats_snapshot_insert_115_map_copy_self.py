import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "stats_snapshot_insert_115", tools / "stats_snapshot_insert_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class MapCopySelfTest(unittest.TestCase):
    def test_self_copy_preserves_entries(self):
        m = _load()
        entries = {b"a": 1, b"b": 2}
        m.map_copy(entries, entries)
        self.assertEqual(entries, {b"a": 1, b"b": 2})

    def test_distinct_copy_control(self):
        m = _load()
        dst = {b"old": 9}
        m.map_copy(dst, {b"a": 1})
        self.assertEqual(dst, {b"a": 1})


if __name__ == "__main__":
    unittest.main()
