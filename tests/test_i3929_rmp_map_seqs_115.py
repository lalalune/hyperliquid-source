"""Replay of RE-002-i3929-rmp-map-seqs (node 115, issue 3929)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3929-rmp-map-seqs"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
import runpy  # noqa: E402
vaults_before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-vaults-binary-inventory/vaults_moves.py"))["before"]  # owners before the moves of that packet


class RmpMapSeqs(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay_and_controls(self):
        out = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True, check=True).stdout
        self.assertIn(out.strip(), (PACKET / "offline.log").read_text())

    def test_windows_are_dependency_code(self):
        records = {r["start"]: r for r in json.loads((PACKET / "records.json").read_text())["records"]}
        mine = [w for w in vaults_before(load_registry(ROOT)["windows"]) if w["source"]["path"].startswith(PACKET.relative_to(ROOT).as_posix() + "/")]
        self.assertTrue(mine)
        for w in mine:
            self.assertEqual((w["component"], w["dependency"]), ("foundation", "vendored-crates"))
            self.assertEqual(w["end"], records[w["start"]]["end"])


if __name__ == "__main__":
    unittest.main()
