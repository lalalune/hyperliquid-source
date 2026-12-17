import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-vec-u8-decode-5824b60"


class VecU8Decode5824b60(unittest.TestCase):
    def test_records(self):
        r = json.loads((PACKET / "records.json").read_text())["records"][0]
        self.assertEqual((r["start"], r["end"], r["bytes"]), (0x5824B60, 0x5824C59, 249))
        self.assertEqual((r["equal_non_relocation_bytes"], r["non_relocation_bytes"]), (233, 233))
        self.assertEqual([f["target_field_destination"] for f in r["relocations"]],
                         ["0x5821250", "0x64df498", "0x64df598", "0x64df508"])

    @unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "target binary not present")
    def test_check(self):
        out = subprocess.run([sys.executable, str(PACKET / "rebuild.py"), "--check"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("CHECK OK: 0x5824b60..0x5824c59 249 B, 236 raw-equal, 233/233 non-relocation bytes equal", out)


if __name__ == "__main__":
    unittest.main()
