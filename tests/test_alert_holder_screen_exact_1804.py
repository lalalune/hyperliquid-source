"""Regression: duplicate NodeIp rows and anchor-overlapping brackets must be refused/excluded."""
import csv
import gzip
import importlib.util
from pathlib import Path
import tempfile
import unittest

TARGET = (Path(__file__).resolve().parents[1]
          / "research/work-items/RE-001-i11362-alert-holder/check.py")
spec = importlib.util.spec_from_file_location("alert_holder_check", TARGET)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def write(items, counted, missing=()):
    owners = items / "RE-001-node115-function-owners"
    owners.mkdir(parents=True)
    with gzip.open(owners / "owners.tsv.gz", "wt", newline="") as f:
        w = csv.writer(f, delimiter="\t")
        w.writerow(["start_va", "end_va", "owner", "rule"])
        w.writerow(["0x1000", "0x1100", "component:transport", "own-location"])
        w.writerow(["0x2000", "0x2100", "component:transport", "own-location"])
    scope = items / "RE-001-node115-identity-gate-scopes"
    scope.mkdir(parents=True)
    with (scope / "missing.tsv").open("w", newline="") as f:
        w = csv.writer(f, delimiter="\t")
        w.writerow(["component", "address", "bytes", "why"])
        w.writerows(missing)
    inv = items / "RE-012-i3911-transport-binary-inventory"
    inv.mkdir(parents=True)
    with (inv / "transport.tsv").open("w", newline="") as f:
        w = csv.writer(f, delimiter="\t")
        w.writerow(["start", "bytes", "counted", "evidence"])
        w.writerows(counted)
    return items


class Exact(unittest.TestCase):
    def test_bracket_must_not_overlap_anchor(self):
        with tempfile.TemporaryDirectory() as d:
            items = write(Path(d), [["0x1f00", "512", "yes", "NodeIp reader"]])
            self.assertEqual(v.screen(items)["brackets"], [])

    def test_duplicate_rows_refused(self):
        with tempfile.TemporaryDirectory() as d:
            items = write(Path(d), [["0x1500", "16", "yes", "NodeIp"],
                                    ["0x1500", "32", "yes", "NodeIp"]])
            with self.assertRaisesRegex(ValueError, "duplicate NodeIp row"):
                v.screen(items)
        with tempfile.TemporaryDirectory() as d:
            items = write(Path(d), [["0x1500", "16", "yes", "NodeIp"]],
                          [["transport", "0x1500", "32", "NodeIp"]])
            with self.assertRaisesRegex(ValueError, "duplicate NodeIp row"):
                v.screen(items)


if __name__ == "__main__":
    unittest.main()
