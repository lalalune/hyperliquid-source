import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-w2"


def load_w2():
    spec = importlib.util.spec_from_file_location(
        "_i11364_unwind_sweep_w2_verify", PACKET / "verify.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestUnwindSweepW2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.w2 = load_w2()
        cls.target = cls.w2.unwind.load_target()

    def test_recheck_results_and_totals(self):
        rows, dropped, totals = self.w2.check(self.target)
        self.assertEqual(rows, 257)
        self.assertEqual(dropped, 0)
        self.assertEqual(totals["open.equal"]["windows"], 228)
        self.assertEqual(totals["improved.equal"]["windows"], 1)
        self.assertEqual(totals["open.padding"]["windows"], 27)
        self.assertEqual(totals["open.cfa-and-table"]["windows"], 1)
        summary = json.loads((PACKET / "summary.json").read_text())
        self.assertEqual(summary["totals"], totals)

    def test_negative_controls_rejected(self):
        ctrl = self.w2.controls(self.target)
        self.assertEqual(len(ctrl), 7)
        for name, outcome in ctrl:
            self.assertEqual(outcome, "rejected", f"control accepted: {name}")

    def test_manifest_sha256(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-unwind-sweep-w2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'harnesses.tsv', 'offline.log', 'records.jsonl', 'results.tsv', 'summary.json', 'verify.py'])
        lines = [ln.strip() for ln in (PACKET / "MANIFEST.sha256").read_text().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 7)
        for ln in lines:
            expected, rel = ln.split(None, 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
