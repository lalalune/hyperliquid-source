"""RE-011 #3922: committed eth_getLogs and eth_estimateGas request polls and their unwind rows recheck against #115."""
from pathlib import Path
import subprocess
import sys
import unittest

ITEMS = Path(__file__).resolve().parents[1] / "research/work-items"


class RequestPolls(unittest.TestCase):
    def run_packet(self, name, *args):
        r = subprocess.run([sys.executable, "-B", str(ITEMS / name / "verify.py"), *args],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout

    def test_get_logs(self):
        out = self.run_packet("RE-011-node115-evm-rpc-identity-batch-12", "--self-test")
        self.assertIn("3706 B", out)
        self.assertIn("controls=4/4 rejected", out)

    def test_estimate_gas(self):
        out = self.run_packet("RE-011-node115-evm-rpc-identity-batch-13", "--self-test")
        self.assertIn("3222 B", out)
        self.assertIn("controls=4/4 rejected", out)

    def test_unwind(self):
        self.assertIn("PASS: 2 ", self.run_packet("RE-002-i11364-unwind-sweep-evm-rpc-polls-3922"))


if __name__ == "__main__":
    unittest.main()
