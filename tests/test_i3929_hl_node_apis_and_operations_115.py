"""Offline verification tests for RE-012-i3929-hl-node-apis-and-operations (RR-10, node #115)."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-012-i3929-hl-node-apis-and-operations"


class TestI3929HlNodeApisAndOperations115(unittest.TestCase):
    def test_verify_and_negative_controls(self) -> None:
        res = subprocess.run(
            [sys.executable, str(PKT / "verify.py"), "--self-test"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + "\n" + res.stderr)
        self.assertIn("PASS: RR-10", res.stdout)
        self.assertIn("SELF-TEST PASS: 6/6 negative corruption controls rejected", res.stdout)

    def test_manifest_hashes(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3929-hl-node-apis-and-operations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'acceptance.json', 'acceptance.log', 'offline.log', 'verify.py'])
        res = subprocess.run(
            ["sha256sum", "-c", "MANIFEST.sha256"],
            cwd=str(PKT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + "\n" + res.stderr)


if __name__ == "__main__":
    unittest.main()
