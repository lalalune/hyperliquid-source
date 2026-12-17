import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-vec-u8-decode-232bd60"


class VecU8Decode232bd60(unittest.TestCase):
    def test_records(self):
        r = json.loads((PACKET / "records.json").read_text())["records"][0]
        self.assertEqual((r["start"], r["end"], r["bytes"]), (0x232BD60, 0x232BE87, 295))
        self.assertEqual((r["equal_non_relocation_bytes"], r["non_relocation_bytes"]), (275, 275))
        self.assertEqual([f["target_field_destination"] for f in r["relocations"]],
                         ["0x2cd7ac0", "0x64df498", "0x64df598", "0x64df4a0", "0x64df508"])

    def test_toolchain_condition(self):
        windows = json.loads((ROOT / "research/byte-windows/fp-serialization.json").read_text())["windows"]
        w = next(w for w in windows if w["id"] == "node115-fp-re005-vec-u8-232bd60")
        self.assertIn("-Zmir-opt-level=1", w["toolchain_condition"])

    @unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "target binary not present")
    def test_check(self):
        out = subprocess.run([sys.executable, str(PACKET / "rebuild.py"), "--check"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("CHECK OK: 0x232bd60..0x232be87 295 B, 276 raw-equal, 275/275 non-relocation bytes equal", out)


if __name__ == "__main__":
    unittest.main()
