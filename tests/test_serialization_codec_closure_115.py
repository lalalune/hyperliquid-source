import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-codec-closure"


class SerializationCodecClosure115Tests(unittest.TestCase):
    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual(len(lines), 7)
        for line in lines:
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def run_script(self, name):
        result = subprocess.run([sys.executable, "-B", str(PACKET / name)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        return result.stdout

    def test_closure_is_reproduced(self):
        out = self.run_script("closure.py")
        self.assertIn("functions 337, 172615 bytes", out)
        self.assertIn("PASS, 4 corrupted records rejected, wrong-argument seed rejected", out)

    def test_counts_run(self):
        out = self.run_script("counts.py")
        self.assertIn("serialization inventory", out)
        self.assertIn("raw-equal ", out)

    def test_corrected_owners(self):
        self.assertIn("PASS 22 core, 16 named", self.run_script("owner_review.py"))


if __name__ == "__main__":
    unittest.main()
