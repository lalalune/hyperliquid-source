import hashlib
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-unwind-records"


class SerializationUnwindRecords115Tests(unittest.TestCase):
    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual(len(lines), 23)
        for line in lines:
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_reproduce_results(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "unwind.py"), "--check"], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout[-2000:] + out.stderr[-2000:])
        self.assertIn("check: 192 codecs, 192 records, 0 disagreements; "
                      "call-site-ranges=11 equal=171 padding=10", out.stdout)
        self.assertIn("is detected", out.stdout)

    def test_padding_is_on_the_compiled_side(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "padding.py")], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout[-2000:] + out.stderr[-2000:])
        self.assertIn("padding rows: 10; compiled side padded with all other fields equal: 10; "
                      "#115 FDE not last in its object: 10", out.stdout)
        self.assertIn("judged padded", out.stdout)


    def test_padding_codecs_are_last_in_their_objects(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "position.py"), "--check"], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout[-2000:] + out.stderr[-2000:])
        self.assertIn("padding rows: 10; compiled FDE last in its object: 10; "
                      "objects with exactly one padded FDE: 10", out.stdout)

    @unittest.skipUnless(shutil.which("rustc"), "rustc not installed")
    def test_last_fde_padding_control(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "lastfde.py")], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout[-2000:] + out.stderr[-2000:])
        self.assertIn("keep unwind fields that differ: cfa", out.stdout)
        self.assertIn("difference 4 B, trimmed equal: True", out.stdout)
        self.assertIn("follow from being last in the object", out.stdout)


if __name__ == "__main__":
    unittest.main()
