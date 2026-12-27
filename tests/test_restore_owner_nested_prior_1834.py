"""Regression: nested prior candidate restored even when the parent window did not move."""
import importlib.util
import io
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-function-owners"
SPEC = importlib.util.spec_from_file_location("owner_history_1834", PACKET / "moved.py")
history = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(history)


class Table:
    def open(self):
        return io.StringIO(
            "window_id\told_component\told_dependency\tnew_component\tnew_dependency\told_label\n"
            "w\talpha\trust-core\tbeta\t\tfirst\n"
            "w\tbeta\t\tgamma\trust-alloc\tsecond\n")


def row(**kw):
    base = dict(id="w", component="gamma", dependency="rust-alloc",
                evidence="later-relocations-final/comparison.json", label="current")
    return dict(base, **kw)


class NestedPrior(unittest.TestCase):
    def test_parent_unmoved_nested_restored(self):
        source = row(id="other", component="gamma", prior_candidate=row())
        result, = history.restore([source], Table())
        prior = result["prior_candidate"]
        self.assertEqual((prior["component"], prior["dependency"], prior["label"]),
                         ("alpha", "rust-core", "first"))

    def test_window_without_evidence(self):
        source = row()
        del source["evidence"]
        result, = history.restore([source], Table())
        self.assertEqual(result["component"], "alpha")


if __name__ == "__main__":
    unittest.main()
