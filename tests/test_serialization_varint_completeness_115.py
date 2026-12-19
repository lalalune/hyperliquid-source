import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-varint-completeness"


class SerializationVarintCompleteness115Tests(unittest.TestCase):
    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual(len(lines), 4)
        for line in lines:
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_no_varint_code_outside_the_closed_list(self):
        result = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout[-2000:] + result.stderr[-2000:])
        out = result.stdout
        self.assertIn("FDEs scanned 135313, prefilter candidates 7226, varint fingerprint hits 22 "
                      "(consensus 1, dependency:vendored-crates 5, outside 1, serialization 15; "
                      "decode 11, encode 11)", out)
        self.assertIn("closed list 337 functions, 21 carry any varint immediate, all 21 are hits", out)
        self.assertIn("outside the closed list: 0x44ad030 (reviewed: not a codec)", out)
        self.assertIn("PASS, 4 of 4 corrupted controls rejected", out)


if __name__ == "__main__":
    unittest.main()
