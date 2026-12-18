"""Check the service cancellation comparison against the authenticated node."""
from pathlib import Path
import subprocess
import sys
import unittest


class ServiceDrop(unittest.TestCase):
    def test_service_cancellation(self):
        packet = Path(__file__).resolve().parents[1] / "research/work-items/RE-015-i3921-info-api-service-drop-115"
        output = subprocess.check_output([sys.executable, packet / "verify.py", "--self-test"], text=True)
        self.assertIn("PASS 56 states, 4 LSDA rows", output)
        self.assertEqual(output.count("rejected "), 9)
