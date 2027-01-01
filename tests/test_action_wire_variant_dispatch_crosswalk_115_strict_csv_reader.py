import ast, csv, io, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/action_wire_variant_dispatch_crosswalk_115.py'
TAB = chr(9); NL = chr(10)
BAD = "a" + TAB + "b" + NL + chr(34) + "x" + TAB + "y" + NL
GOOD = "a" + TAB + "b" + NL + "1" + TAB + "2" + NL

class StrictCsvReaderTest(unittest.TestCase):
    def test_all_readers_strict(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute)
                 and n.func.attr in ("DictReader", "reader")
                 and isinstance(n.func.value, ast.Name)
                 and n.func.value.id == "csv"]
        self.assertTrue(calls)
        for node in calls:
            self.assertTrue(any(k.arg == "strict" for k in node.keywords))

    def test_bad_quoting_silent_without_strict(self):
        rows = list(csv.DictReader(io.StringIO(BAD), delimiter=TAB))
        self.assertTrue(rows)

    def test_bad_quoting_raises_with_strict(self):
        with self.assertRaises(csv.Error):
            list(csv.DictReader(io.StringIO(BAD), delimiter=TAB, strict=True))

    def test_normal_tsv_unchanged(self):
        rows = list(csv.DictReader(io.StringIO(GOOD), delimiter=TAB, strict=True))
        self.assertEqual(rows, [{"a": "1", "b": "2"}])

if __name__ == "__main__":
    unittest.main()
