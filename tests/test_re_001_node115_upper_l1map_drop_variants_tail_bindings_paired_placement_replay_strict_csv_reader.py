import ast, csv, io, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/paired-placement/replay.py'

class StrictCsvReaderTest(unittest.TestCase):
    def test_every_csv_reader_is_strict(self):
        calls = [n for n in ast.walk(ast.parse(TARGET.read_text(encoding="utf-8")))
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                 and n.func.attr in ("reader", "DictReader")
                 and isinstance(n.func.value, ast.Name) and n.func.value.id == "csv"]
        self.assertTrue(calls)
        for call in calls:
            kw = {k.arg: k.value for k in call.keywords}
            self.assertIn("strict", kw)
            self.assertIs(kw["strict"].value, True)

    def test_malformed_quoting_is_refused_not_repaired(self):
        # Without strict=True the stray quote is silently dropped.
        self.assertEqual(list(csv.reader(io.StringIO('"a"b\tc\n'), delimiter="\t")),
                         [["ab", "c"]])
        with self.assertRaises(csv.Error):
            list(csv.reader(io.StringIO('"a"b\tc\n'), delimiter="\t", strict=True))
        # An unterminated quote silently swallows the rest of the input.
        self.assertEqual(list(csv.reader(io.StringIO('"abc\tdef\n'), delimiter="\t")),
                         [["abc\tdef\n"]])
        with self.assertRaises(csv.Error):
            list(csv.reader(io.StringIO('"abc\tdef\n'), delimiter="\t", strict=True))

    def test_canonical_tsv_positive_controls(self):
        text = "name\tcount\nalpha\t1\nbeta\t2\n"
        self.assertEqual(list(csv.reader(io.StringIO(text), delimiter="\t", strict=True)),
                         [["name", "count"], ["alpha", "1"], ["beta", "2"]])
        self.assertEqual(
            list(csv.DictReader(io.StringIO(text), delimiter="\t", strict=True)),
            [{"name": "alpha", "count": "1"}, {"name": "beta", "count": "2"}])
        # A canonically quoted field still parses exactly as before.
        self.assertEqual(
            list(csv.reader(io.StringIO('"a""b"\tc\n'), delimiter="\t", strict=True)),
            [['a"b', "c"]])

if __name__ == "__main__":
    unittest.main()
