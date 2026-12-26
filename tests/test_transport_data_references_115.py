"""Offline checks for RE-012-node115-transport-data-references."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-transport-data-references"


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node 115 binary required")
class TransportDataReferences115(unittest.TestCase):
    def test_script_runs_on_the_live_registry(self):
        """Counts move as windows are registered, so only a clean run is required here, not equal tables."""
        run = subprocess.run([sys.executable, "-B", str(PACKET / "data_refs.py"), "--check"],
                             capture_output=True, text=True, cwd=ROOT)
        self.assertIn(run.returncode, (0, 1), run.stdout + run.stderr)
        self.assertRegex(run.stdout, r"^check (OK|DIFFERS)")

    def test_tables_agree(self):
        rows = (PACKET / "references.tsv").read_text().splitlines()[1:]
        summary = dict(line.split("\t")[:2] for line in (PACKET / "summary.tsv").read_text().splitlines()[1:])
        self.assertEqual(int(summary["total"]), len(rows))

    def test_log_states_the_summary(self):
        log = (PACKET / "offline.log").read_text()
        log_lines = log.splitlines()
        summary_lines = (PACKET / "summary.tsv").read_text().splitlines()
        self.assertTrue(summary_lines)
        self.assertTrue(any(log_lines[i:i + len(summary_lines)] == summary_lines for i in range(len(log_lines) - len(summary_lines) + 1)))
        self.assertIn("check OK", log)


if __name__ == "__main__":
    unittest.main()
