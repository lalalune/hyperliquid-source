import json
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-011-i3922-api-error-converter"


class ApiErrorConverterPartialTest(unittest.TestCase):
    def test_static_verifier_preserves_partial_claim(self):
        proc = subprocess.run(
            ["python3", str(PACKET / "verify.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PASS (PARTIAL): target 284 B; candidate 274 B", proc.stdout)
        self.assertIn("no window claimed", proc.stdout)

    def test_partial_window_is_not_registered(self):
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(records["status"], "partial_unregistered")
        self.assertEqual(records["target"]["length"], 284)
        self.assertEqual(records["candidate"]["length"], 274)
        self.assertFalse(records["credit"]["registered_window"])
        registry = json.loads((ROOT / "research" / "byte-windows" / "fp-evm-rpc.json").read_text())

        def contains_start(value):
            if isinstance(value, dict):
                return any(k == "start" and v == 0x1705060 or contains_start(v) for k, v in value.items())
            if isinstance(value, list):
                return any(contains_start(item) for item in value)
            return False

        self.assertFalse(contains_start(registry), "partial converter must not receive byte-window credit")


if __name__ == "__main__":
    unittest.main()
