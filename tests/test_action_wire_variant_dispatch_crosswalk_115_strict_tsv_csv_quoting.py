"""Tests for strict-tsv-csv-quoting in tools/action_wire_variant_dispatch_crosswalk_115.py.

The tool writes TSV evidence with csv.writer/DictWriter
(delimiter="\t", lineterminator="\n") but leaves quoting at the
csv default QUOTE_MINIMAL. A field containing a tab, quote or
newline is then silently wrapped in double quotes (inner quotes
doubled): a tab field turns one column into two for any consumer
splitting lines on tabs, and a newline field splits one record
across lines, instead of failing at write time. The tool now
passes quoting=csv.QUOTE_NONE at its 1 writer site(s), so such
a field raises csv.Error and plain fields are byte-identical.
Source is checked by AST/text so module-level setup is not
executed; behaviour controls show the silent quoting and the
guarded form.
"""
import csv
import io
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/action_wire_variant_dispatch_crosswalk_115.py'

def render(quoting, row):
    out = io.StringIO()
    writer = csv.writer(out, delimiter="\t", lineterminator="\n", quoting=quoting)
    writer.writerow(row)
    return out.getvalue()

class StrictTsvCsvQuotingTest(unittest.TestCase):
    def test_every_site_guarded(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(src.count("quoting=csv.QUOTE_NONE"), 1)

    def test_positive_control_plain_row_unchanged(self):
        row = ["alpha", "42", "0xdeadbeef"]
        self.assertEqual(render(csv.QUOTE_MINIMAL, row), "alpha\t42\t0xdeadbeef\n")
        self.assertEqual(render(csv.QUOTE_NONE, row), "alpha\t42\t0xdeadbeef\n")

    def test_tab_field_silently_quotes_and_shifts_columns_unguarded(self):
        text = render(csv.QUOTE_MINIMAL, ["x", "a\tb", "y"])
        self.assertEqual(text, 'x\t"a\tb"\ty\n')
        self.assertEqual(len(text.rstrip("\n").split("\t")), 4)

    def test_guarded_tab_quote_newline_fields_raise(self):
        for field in ("a\tb", 'a"b', "a\nb", "a\rb"):
            with self.assertRaises(csv.Error):
                render(csv.QUOTE_NONE, ["x", field, "y"])

if __name__ == "__main__":
    unittest.main()
