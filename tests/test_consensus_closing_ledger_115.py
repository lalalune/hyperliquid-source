"""RE-008 consensus closing ledger (issue 3926): the stored counts follow from the stored tables, and the function set
is the counted set of the call-target closure."""
import csv
import json
import unittest
from collections import Counter
from pathlib import Path

ITEMS = Path(__file__).resolve().parents[1] / "research/work-items"
PACKET = ITEMS / "RE-008-node115-consensus-closing-ledger"


def table(path):
    with path.open() as handle:
        return list(csv.DictReader(handle, delimiter="\t"))


class ConsensusClosingLedgerTests(unittest.TestCase):
    def setUp(self):
        self.summary = json.loads((PACKET / "summary.json").read_text())
        self.functions = table(PACKET / "functions.tsv")

    def test_function_counts(self):
        rows, s = self.functions, self.summary
        self.assertEqual(len(rows), s["functions"])
        self.assertEqual(sum(int(r["size"]) for r in rows), s["bytes"])
        self.assertEqual(sum(r["window"] == "yes" for r in rows), s["with_window"])
        self.assertEqual(Counter(r["unwind"] for r in rows), s["unwind_records"])

    def test_field_counts(self):
        fields = self.summary["relocation_fields"]
        self.assertEqual(sum(int(r["fields"]) for r in self.functions), sum(fields.values()))
        self.assertEqual(sum(int(r["fields_compared"]) for r in self.functions),
                         sum(v for k, v in fields.items() if k.endswith(" compared")))

    def test_object_counts(self):
        seen = Counter(f"{r['section']} {'compared' if r['compared'] == 'yes' else 'open'}" for r in table(PACKET / "data.tsv"))
        self.assertEqual(seen, self.summary["referenced_objects"])

    def test_function_set_is_the_counted_set(self):
        text = (ITEMS / "RE-008-node115-consensus-call-target-closure/counted.tsv").read_text()
        for row in self.functions:
            self.assertIn(row["start"], text)
        self.assertEqual(len(text.splitlines()) - 1, len(self.functions))


if __name__ == "__main__":
    unittest.main()
