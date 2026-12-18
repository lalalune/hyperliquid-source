import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-002-node115-library-owner-corrections"


class LibraryOwnerCorrections115(unittest.TestCase):
    def run_script(self, *args):
        proc = subprocess.run([sys.executable, "-B", str(PKT / args[0]), *args[1:]], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        return proc.stdout

    def test_rule_and_literals_derive_the_listed_windows(self):
        self.assertIn("DERIVED 255 trait-impl windows and 9 literals", self.run_script("owners.py", "--derive"))

    def test_corrected_owners_are_registered(self):
        self.assertIn("CHECKED 264 windows", self.run_script("owners.py", "--check"))

    def test_location_count(self):
        self.assertIn("LOCATIONS 255 trait-impl windows, 87 reference a Location", self.run_script("locations.py"))


if __name__ == "__main__":
    unittest.main()
