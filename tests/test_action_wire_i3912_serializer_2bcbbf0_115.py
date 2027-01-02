import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-010-i3912-action-serializer-2bcbbf0"


class ActionWireSerializer2bcbbf0Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        mf = PKT / "MANIFEST.sha256"
        self.assertTrue(mf.is_file())
        checked = 0
        for line in mf.read_text(encoding='utf-8').splitlines():
            if not line.strip():
                continue
            digest, rel = line.split(None, 1)
            path = PKT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)
            checked += 1
        self.assertEqual(checked, 5)

    def test_verify_and_registered(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "verify.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("PASS 0x2bcbbf0..0x2bce565 (10613 B)", proc.stdout)
        self.assertIn("8765/8765 unmasked, all 10613 placed", proc.stdout)
        shard = json.loads((ROOT / "research/byte-windows/fp-action-wire.json").read_text(encoding='utf-8'))
        ids = {w["id"] for w in shard["windows"]}
        self.assertIn("node115-fp-action-wire-serializer-2bcbbf0", ids)


if __name__ == "__main__":
    unittest.main()
