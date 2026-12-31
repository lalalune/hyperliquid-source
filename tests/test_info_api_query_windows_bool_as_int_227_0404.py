"""info-api-query-windows-bool-as-int: regression test (seri227)."""
import ast
import tempfile
import unittest
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1] / "tests/info_api_query_windows.py"


def load(ns):
    tree = ast.parse(TARGET.read_text(encoding="utf-8"))
    nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(TARGET), "exec"), ns)
    return ns


def require(ok, message):
    if not ok:
        raise AssertionError(message)


class Rows:
    def __init__(self, root, registry):
        pass

    def pinned(self, live, matches):
        return live

    def compare(self, row):
        return {}


class RegressionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.packet = self.root / "pkt"
        self.packet.mkdir()
        window = {"target": "node115", "start": 1, "end": 2, "component": "info-api"}
        self.ns = load({"ROOT": self.root, "Path": Path, "require": require,
                        "load_registry": lambda root: {"windows": [window]},
                        "ReplacedRows": Rows})

    def tearDown(self):
        self.tmp.cleanup()

    def test_well_formed_window(self):
        self.assertEqual(self.ns["query_window"](self.packet, 1, 2)["start"], 1)

    def test_bool_window_rejected(self):
        with self.assertRaises(AssertionError):
            self.ns["query_window"](self.packet, True, 2)


if __name__ == "__main__":
    unittest.main()
