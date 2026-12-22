import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-unwind-records"


class SerializationUnwindRecords115Tests(unittest.TestCase):
    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual(len(lines), 9)
        for line in lines:
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_reproduce_results(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "unwind.py"), "--check"], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout[-2000:] + out.stderr[-2000:])
        self.assertIn("check: 192 codecs, 189 records, 0 disagreements; "
                      "call-site-ranges=11 equal=157 no-candidate=3 padding=21", out.stdout)
        self.assertIn("is detected", out.stdout)


if __name__ == "__main__":
    unittest.main()
