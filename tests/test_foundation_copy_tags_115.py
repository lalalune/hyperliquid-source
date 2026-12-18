import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-copy-tags"


def registry():
    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    out = {}
    for p in ["research/byte-windows.json"] + reg.get("shards", []):
        for w in json.loads((ROOT / p).read_text()).get("windows", []):
            if w.get("target") == "node115":
                out[w["id"]] = w
    return out


class CopyTagTests(unittest.TestCase):
    def test_tagged_windows_carry_the_original_tag(self):
        reg = registry()
        rows = list(csv.DictReader((PACKET / "tagged.tsv").open(), delimiter="\t"))
        self.assertEqual(len(rows), 89)
        review = {r["window_id"]: r for r in csv.DictReader((PACKET / "review.tsv").open(), delimiter="\t")}
        for r in rows:
            w = reg[r["window_id"]]
            self.assertEqual(w["component"], "foundation")
            self.assertEqual(w.get("dependency"), r["dependency"], r["window_id"])
            self.assertEqual(reg[review[r["window_id"]]["original"]].get("dependency"), r["dependency"])

    def test_no_untagged_copy_of_a_tagged_original_is_left(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([sys.executable, str(PACKET / "verify.py"), "--out", tmp], check=True, cwd=ROOT,
                           capture_output=True)
            verdicts = json.loads((Path(tmp) / "summary.json").read_text())["verdicts"]
        self.assertNotIn("same function, tag added", verdicts)
        self.assertFalse([v for v in verdicts if v.startswith("kept")], verdicts)


if __name__ == "__main__":
    unittest.main()
