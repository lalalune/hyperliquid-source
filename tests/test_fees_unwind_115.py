import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-node115-fees-unwind"
TARGET = ROOT / "artifacts/node/115/hl-node"


class FeesUnwind115Test(unittest.TestCase):
    def test_manifest(self) -> None:
        for line in (PKT / "MANIFEST.sha256").read_text(encoding='utf-8').splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_check(self) -> None:
        proc = subprocess.run([sys.executable, "-B", str(PKT / "unwind.py"), "--check"], cwd=ROOT,
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])


if __name__ == "__main__":
    unittest.main()
