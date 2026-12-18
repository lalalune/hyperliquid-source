"""Reproduce the settled-question callee discrimination check."""
from pathlib import Path
import subprocess
import sys
import unittest


class QuestionDrop(unittest.TestCase):
    def test_map_specialization(self):
        packet = Path(__file__).resolve().parents[1] / "research/work-items/RE-015-i3921-info-api-question-drop-115"
        log = subprocess.check_output([sys.executable, packet / "verify.py", "--self-test"], text=True)
        self.assertIn("PASS 1 FDE, 65 B", log)
        self.assertIn("rejected map type", log)
        self.assertIn("rejected panic file", log)
        self.assertEqual(log.count("rejected "), 6)
