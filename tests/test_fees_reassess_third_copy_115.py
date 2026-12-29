"""RE-004 #3913: 0x2bed270 of node #115 is a third compiled copy of reassess_fees (0x54c7b10)."""
import hashlib
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-i3913-fees-reassess-third-copy"
BINARY = ROOT / "artifacts/node/115/hl-node"


class ThirdCopy(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3913-fees-reassess-third-copy/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'copy.py', 'facts.json', 'offline.log'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_the_copy_has_no_offset_or_constant_of_its_own(self):
        facts = json.loads((PACKET / "facts.json").read_text())
        self.assertEqual(facts["sizes"], {"0x2bed270": 2610, "0x54c7b10": 3067, "0x54c6f10": 3067})
        self.assertEqual((facts["state_offsets"]["only_copy"], facts["constants"]["only_copy"]), ([], []))
        self.assertNotIn("other instructions", [row[2] for row in facts["calls"].values()])

    @unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20, "node 115 binary absent")
    @unittest.skipUnless(importlib.util.find_spec("capstone"), "capstone absent")
    def test_facts_and_controls(self):
        p = subprocess.run([sys.executable, "-B", str(PACKET / "copy.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(p.stdout, (PACKET / "offline.log").read_text())


if __name__ == "__main__":
    unittest.main()
