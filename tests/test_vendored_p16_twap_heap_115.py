"""Recheck the TWAP running-heap reader 0x3fc4660 (BinaryHeap of Reverse keys)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research/work-items/RE-002-node115-vendored-p16-twap-heap"


class VendoredP16TwapHeap(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PKT / "census.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 1 windows 864 bytes", run.stdout)

    def test_windows_stay_in_scope_and_match_the_shard(self):
        census = json.loads((PKT / "census.json").read_text())
        scope = dict((int(x.split("\t")[0], 16), int(x.split("\t")[1], 16)) for x in (PKT / "scope.tsv").read_text().splitlines()[1:])
        shard = json.loads((ROOT / "research/byte-windows/vendored-crates-p16-twap-heap.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in shard], [(w["start"], w["end"]) for w in census["windows"]])
        for w in census["windows"]:
            self.assertEqual(scope[w["start"]], w["end"])
            self.assertEqual(w["dependency"], "vendored-crates")

    def test_owner_override(self):
        shard = json.loads((ROOT / "research/byte-windows/vendored-crates-p16-twap-heap.json").read_text())["windows"]
        comp = {w["start"]: (w["component"], w["dependency"]) for w in shard}
        self.assertEqual(set(comp.values()), {("foundation", "vendored-crates")})
        self.assertEqual(set(comp), {0x3fc4660})

    def test_labels_name_the_recorded_harness_record(self):
        names = {int(l.split("\t")[0], 16): l.split("\t")[2] for l in (PKT / "names.tsv").read_text().splitlines()[1:]}
        shard = json.loads((ROOT / "research/byte-windows/vendored-crates-p16-twap-heap.json").read_text())["windows"]
        for w in shard:
            self.assertRegex(w["label"], "harness (record|symbol)")
            self.assertTrue(names[w["start"]])

    def test_harness_differs_from_p05_only_in_the_heap_type(self):
        diff = (PKT / "harness.diff").read_text()
        changed = [l for l in diff.splitlines() if l[:1] in "+-" and not l.startswith(("+++", "---"))]
        self.assertEqual(len(changed), 2)
        self.assertIn("BinaryHeap<std::cmp::Reverse<small::TwapHeapKey>>", changed[1])
        self.assertIn("BinaryHeap<std::cmp::Reverse<small::TwapHeapKey>>", (PKT / "harness/l/src/book.rs").read_text())


if __name__ == "__main__":
    unittest.main()
