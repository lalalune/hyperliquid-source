"""RE-002 #11364 / #3911: transport unwind sweep wave 4 recheck against #115 and negative controls."""
import hashlib
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-transport-wave4"
SPEC = importlib.util.spec_from_file_location("unwind_sweep_transport_wave4_3911", PACKET / "verify.py")
mod = importlib.util.module_from_spec(SPEC)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("failed to load wave4 verify.py")
SPEC.loader.exec_module(mod)


class UnwindSweepTransportWave4_3911(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = mod.unwind.load_target()

    def test_manifest_sha256(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-unwind-sweep-transport-wave4/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'harnesses.tsv', 'offline.log', 'records.jsonl', 'results.tsv', 'summary.json', 'verify.py'])
        lines = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        self.assertGreaterEqual(len(lines), 7)
        for line in lines:
            digest, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, rel)

    def test_rows_recheck(self):
        rows, dropped, totals = mod.check(self.target)
        self.assertEqual(rows, 14)
        self.assertLess(dropped, rows)  # windows whose owner was corrected later; they are rechecked too
        self.assertEqual(totals["open.equal"]["windows"], 13)
        self.assertEqual(totals["open.padding"]["windows"], 1)
        self.assertEqual(sum(v["windows"] for v in totals.values()), rows)

    def test_negative_controls_rejected(self):
        results = mod.controls(self.target)
        self.assertGreaterEqual(len(results), 6)
        for name, outcome in results:
            self.assertEqual(outcome, "rejected", name)


if __name__ == "__main__":
    unittest.main()
