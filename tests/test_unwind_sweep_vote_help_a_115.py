"""RE-002 #11364, RE-010 #3912: unwind records of eight functions around the vote-global executors."""
import contextlib
import hashlib
import io
import json
import runpy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-vote-help-a"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_registry  # noqa: E402


class UnwindSweepVoteHelpA(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tool = runpy.run_path(str(PACKET / "verify.py"))
        cls.compiled, cls.given = json.loads((PACKET / "compiled.json").read_text()), cls.tool["load"]()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-unwind-sweep-vote-help-a/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.py', 'compiled.json', 'offline.log', 'results.tsv', 'steps.tsv', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_recomputed_result_and_controls(self):
        self.assertEqual(self.tool["check"](self.compiled, self.given), 8)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.tool["self_test"](self.compiled, self.given)
        self.assertIn("41 corrupted inputs refused", out.getvalue())

    def test_the_ledger_has_the_verdicts(self):
        merged = unwind_registry.import_ledgers(self.given[1], ROOT)
        for start in self.tool["steps"]():
            want = "padding" if start in (0x2933D10, 0x420FE10) else "equal"
            self.assertEqual(merged[start]["result"], want, hex(start))


if __name__ == "__main__":
    unittest.main()
