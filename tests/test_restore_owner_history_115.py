"""Regression tests for restoring historical window owners."""
import importlib.util
import io
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-function-owners"
SPEC = importlib.util.spec_from_file_location("owner_history", PACKET / "moved.py")
history = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(history)


class Table:
    def __init__(self):
        self.reads = 0
        self.rows = ("w\talpha\trust-core\tbeta\t\tfirst\n"
                     "w\tbeta\t\tgamma\trust-alloc\tsecond\n")

    def open(self):
        self.reads += 1
        return io.StringIO("window_id\told_component\told_dependency\tnew_component\tnew_dependency\told_label\n"
                           + self.rows)


def row():
    return dict(id="w", component="gamma", dependency="rust-alloc",
                evidence="later-relocations-final/comparison.json", label="current")


class RestoreHistory(unittest.TestCase):
    def test_nested_rows_read_table_once(self):
        table = Table()
        source = dict(row(), prior_candidate=dict(row(), prior_candidate=row()))
        untouched = dict(row(), id="other")
        first, other, last = history.restore([source, untouched, row()], table)
        self.assertEqual(table.reads, 1)
        self.assertEqual(other, untouched)
        for item in (first, first["prior_candidate"], first["prior_candidate"]["prior_candidate"], last):
            self.assertEqual((item["component"], item["dependency"], item["label"]),
                             ("alpha", "rust-core", "first"))

    def test_next_call_sees_new_table(self):
        table = Table()
        self.assertEqual(history.restore([row()], table)[0]["component"], "alpha")
        table.rows = "w\tdelta\t\tgamma\trust-alloc\tupdated\n"
        restored, = history.restore([row()], table)
        self.assertEqual(restored["component"], "delta")
        self.assertNotIn("dependency", restored)
        self.assertEqual(table.reads, 2)

    def test_unrelated_history_is_not_followed(self):
        source = dict(row(), evidence="independent/records.json", prior_candidate=row())
        result, = history.restore([source], Table())
        self.assertEqual(result["prior_candidate"], row())
        self.assertEqual(result["component"], "alpha")


if __name__ == "__main__":
    unittest.main()
