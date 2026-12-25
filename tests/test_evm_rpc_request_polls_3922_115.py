"""RE-011 #3922: committed request and job polls and their unwind rows recheck against #115."""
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

    def test_blocking_jobs(self):
        out = self.run_packet("RE-011-node115-evm-rpc-identity-batch-14", "--self-test")
        self.assertIn("0x2b29f80: 2534 B", out)
        self.assertIn("0x2b215d0: 2614 B", out)
        self.assertIn("controls=5/5 rejected", out)

    def test_estimate_gas_handler(self):
        out = self.run_packet("RE-011-node115-evm-rpc-identity-batch-15", "--self-test")
        self.assertIn("0x2a225c0 3471 B", out)
        self.assertIn("controls=4/4 rejected", out)

    def test_block_receipts_handler(self):
        out = self.run_packet("RE-011-node115-evm-rpc-identity-batch-16", "--self-test")
        self.assertIn("0x2a238e0 3999 B", out)
        self.assertIn("controls=4/4 rejected", out)

    def test_transaction_receipt_handler(self):
        out = self.run_packet("RE-011-node115-evm-rpc-identity-batch-17", "--self-test")
        self.assertIn("0x2a26d40 5568 B", out)
        self.assertIn("controls=4/4 rejected", out)

    def test_fee_history_handler(self):
        out = self.run_packet("RE-011-node115-evm-rpc-identity-batch-19", "--self-test")
        self.assertIn("0x2a1fd20 8013 B", out)
        self.assertIn("controls=4/4 rejected", out)

    def test_call_handler(self):
        out = self.run_packet("RE-011-node115-evm-rpc-identity-batch-20", "--self-test")
        self.assertIn("0x2a2a0e0 6050 B", out)
        self.assertIn("controls=4/4 rejected", out)

    def test_get_logs_handler(self):
        out = self.run_packet("RE-011-node115-evm-rpc-identity-batch-21", "--self-test")
        self.assertIn("0x2a2cb70 9559 B", out)
        self.assertIn("controls=4/4 rejected", out)

    def test_gas_limit_retry(self):
        out = self.run_packet("RE-011-i3922-gas-limit-retry-match", "--self-test")
        self.assertIn("0x2a05ac0 1174 B", out)
        self.assertIn("controls=5/5 rejected", out)

    def test_json_rpc_route(self):
        out = self.run_packet("RE-011-node115-evm-rpc-identity-batch-22", "--self-test")
        self.assertIn("0x2e3cb60 8611 B", out)
        self.assertIn("controls=4/4 rejected", out)

    def test_unwind(self):
        self.assertIn("PASS: 11 ", self.run_packet("RE-002-i11364-unwind-sweep-evm-rpc-polls-3922"))


if __name__ == "__main__":
    unittest.main()
