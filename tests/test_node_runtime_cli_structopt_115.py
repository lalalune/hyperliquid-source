"""Checks for RE-012-node115-cli-structopt-derive (node 115, issue 3927)."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-cli-structopt-derive"


class CliStructoptTests(unittest.TestCase):
    def test_manifest(self):
        listed = {}
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            listed[name] = digest
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual(files - {"MANIFEST.sha256"}, set(listed))

    def test_records_match_the_target_and_log(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("23 functions, 60910 bytes, 57114 raw equal, all equal outside operands", out)
        self.assertIn("rejected bit flips: 56306", out)
        self.assertTrue((PACKET / "offline.log").read_text().endswith(out))


if __name__ == "__main__":
    unittest.main()
