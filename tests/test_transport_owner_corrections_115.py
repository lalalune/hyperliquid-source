"""Offline checks for RE-012-node115-transport-owner-corrections."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-transport-owner-corrections"
EXPECTED = (
    "transport -> action-wire   12 windows  15240 B\n"
    "transport -> orderbook     12 windows   7452 B\n"
    "transport -> action-wire    5 data windows  5719 B\n"
    "transport -> orderbook      1 data windows    31 B\n"
    "negative controls rejected: foreign token, foreign caller, foreign caller chain, foreign caller token, "
    "foreign data reference\n"
)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node 115 binary required")
class TransportOwnerCorrections115(unittest.TestCase):
    def test_owners_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(run.stdout, EXPECTED)
        self.assertIn(EXPECTED, (PACKET / "offline.log").read_text())

    def test_restore_gives_the_earlier_owner(self):
        import runpy
        restore = runpy.run_path(str(PACKET / "corrections.py"))["restore"]
        moved = {"id": "elf-rmp-action-readers-1a12480", "component": "action-wire", "label": "x"}
        other = {"id": "other", "component": "action-wire", "label": "y"}
        self.assertEqual([w["component"] for w in restore([moved, other])], ["transport", "action-wire"])


if __name__ == "__main__":
    unittest.main()
