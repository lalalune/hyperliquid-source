"""RE-002 #11364 / #3917 / #3910: bridge + storage unwind sweep recheck against #115 and negative controls."""
import hashlib
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-bridge-storage"
SPEC = importlib.util.spec_from_file_location("unwind_sweep_bridge_storage_115", PACKET / "verify.py")
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("failed to load bridge-storage verify.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class UnwindSweepBridgeStorage115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = mod.unwind.load_target()

    def test_manifest_sha256(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-unwind-sweep-bridge-storage/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'harnesses.tsv', 'offline.log', 'records.jsonl', 'results.tsv', 'summary.json', 'verify.py'])
        lines = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        self.assertGreaterEqual(len(lines), 7)
        for line in lines:
            digest, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, rel)

    def test_rows_recheck_and_read_only(self):
        tracked = [PACKET / name for name in ("results.tsv", "records.jsonl", "harnesses.tsv", "summary.json")]
        before = {p: (p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest()) for p in tracked}
        rows, dropped, totals = mod.check(self.target)
        after = {p: (p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest()) for p in tracked}
        self.assertEqual(before, after, "check() mutated tracked packet files")
        self.assertEqual(rows, 28)
        self.assertEqual(dropped, 0)
        self.assertEqual(totals["open.equal"]["windows"], 22)
        self.assertEqual(totals["open.padding"]["windows"], 6)
        self.assertEqual(sum(v["windows"] for v in totals.values()), rows)

    def test_negative_controls_rejected(self):
        results = mod.controls(self.target)
        self.assertGreaterEqual(len(results), 6)
        for name, outcome in results:
            self.assertEqual(outcome, "rejected", name)


if __name__ == "__main__":
    unittest.main()
