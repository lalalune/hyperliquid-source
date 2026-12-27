"""Query lookup guard 0x2a890d0 in node 115 (issue 3920): unmatched same-extent candidate."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3920-pdi-lookup-guard-partial"


class PdiLookupGuard(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), want, name)

    def test_stored_window(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "build.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("0x2a890d0 538 exchange 438 raw-equal, 78 differ outside relocations, 6 relocations", run.stdout)

    def test_instruction_diff(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "build.py"), "--idiff"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("120 node instructions, 119 rebuild instructions, 17 differing lines", run.stdout)

    def test_row_moved_to_the_matching_packet(self):
        plan = json.loads((PACKET / "plan.json").read_text())
        rows = json.loads((ROOT / "research/byte-windows" / plan["shard"]).read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in rows], [(0x2a890d0, 0x2a892ea)])
        self.assertEqual({w["component"] for w in rows}, {"exchange"})
        self.assertIn("RE-010-node115-exchange-backstop-withdraw-2a890d0", rows[0]["evidence"])


if __name__ == "__main__":
    unittest.main()
