"""The README prerequisite must match the Python setup.sh accepts.

The Get started section said "Python 3.10+" and then ran
./scripts/setup.sh, which asserts Python >= 3.11 (the pinned
numpy==2.3.5 needs 3.11+), so a reader on Python 3.10 who followed the
README exactly was rejected by the first command.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ReadmePythonPrerequisiteTests(unittest.TestCase):
    def test_readme_python_floor_matches_setup(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        setup = (ROOT / "scripts/setup.sh").read_text(encoding="utf-8")
        doc = re.search(r"Python (\d+)\.(\d+)\+", readme)
        gate = re.search(r"version_info >= \((\d+),\s*(\d+)\)", setup)
        self.assertIsNotNone(doc)
        self.assertIsNotNone(gate)
        self.assertEqual((int(doc.group(1)), int(doc.group(2))),
                         (int(gate.group(1)), int(gate.group(2))))


if __name__ == "__main__":
    unittest.main()
