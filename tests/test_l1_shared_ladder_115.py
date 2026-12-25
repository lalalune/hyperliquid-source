"""RE-010 #3914: node #115 ladder builder 0x38bddf0 rebuilds to the target bytes outside 14 relocation fields."""
import hashlib
import json
import runpy
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from registry_history import packet_row  # noqa: E402
PACKET = ROOT / "research/work-items/RE-010-node115-ladder-identity"


class LadderIdentity115Tests(unittest.TestCase):
    def test_packet_replays(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), [569, 513, 513])

    def test_registry_row(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        row, = [w for w in reg["windows"] if w["id"] == "node115-i3914-l1-shared-ladder-38bddf0"]
        row = packet_row(self, row, PACKET.name)
        self.assertEqual((row["start"], row["end"]), (0x38bddf0, 0x38be029))
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(records["relocations"]), 14)
        self.assertTrue(records["comparison"]["relocation_qualified"])
        self.assertEqual((row["target"], row["component"]), ("node115", "l1-shared"))
        self.assertEqual(row["target_body_sha256"], records["target_body_sha256"])
        base = PACKET.relative_to(ROOT).as_posix()
        for name in ("body.bin", "records.json"):
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(),
                             reg["evidence_sha256"][f"{base}/{name}"])
        self.assertEqual(row["source"], {"path": f"{base}/body.bin", "encoding": "binary",
                                         "offset": 0, "length": 569,
                                         "body_sha256": records["source_body_sha256"]})
        self.assertEqual(row["evidence"], f"{base}/records.json")
        self.assertEqual(row["relocations"], {"path": row["evidence"], "pointer": ["relocations"]})

    def test_reject_unrecognized_layouts(self):
        check = runpy.run_path(str(PACKET / "verify.py"))["check_layout"]
        saved = (PACKET / "body.bin").read_bytes()
        check(saved, saved)
        for offset in (0, 0x26, 0x90, 0xc2, 0x235):
            changed = bytearray(saved)
            changed[offset] ^= 1
            with self.assertRaisesRegex(ValueError, "unknown ladder link layout"):
                check(changed, saved)
            with self.assertRaisesRegex(ValueError, "archived ladder changed"):
                check(saved, changed)


if __name__ == "__main__":
    unittest.main()
