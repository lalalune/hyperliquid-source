import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "options_dump_115", tools / "options_dump_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CollectorNulTest(unittest.TestCase):
    def test_collector_name_stops_at_nul(self):
        m = _load()
        lines = m.dump_lines(
            {"table_properties_collectors": ["a\x00b", "c"]})
        self.assertIn("Options.table_properties_collectors: a;c;", lines)

    def test_collector_names_plain(self):
        m = _load()
        lines = m.dump_lines(
            {"table_properties_collectors": ["x", "y"]})
        self.assertIn("Options.table_properties_collectors: x;y;", lines)
        lines = m.dump_lines({"table_properties_collectors": []})
        self.assertIn("Options.table_properties_collectors: ", lines)


if __name__ == "__main__":
    unittest.main()
