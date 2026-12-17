"""RE-010 #3914: node #115 address-set initialisers 0x46e7ff0/0x46e83c0/0x46e87c0 rebuild outside relocation fields."""
import hashlib
import json
import runpy
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-chain-ext-address-sets"


class AddressSetIdentity115Tests(unittest.TestCase):
    def test_packet_replays(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]),
                         [["set1", 968, 916, 916], ["set2", 968, 916, 916], ["set3", 968, 916, 916]])

    def test_registry_rows(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        rows = [w for w in reg["windows"] if w["id"].startswith("node115-i3914-l1-shared-address-set-")]
        self.assertEqual(sorted((w["start"], w["end"]) for w in rows),
                         [(0x46e7ff0, 0x46e83b8), (0x46e83c0, 0x46e8788), (0x46e87c0, 0x46e8b88)])
        records = json.loads((PACKET / "records.json").read_text())
        base = PACKET.relative_to(ROOT).as_posix()
        for name in ("records.json", "body.bin"):
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(),
                             reg["evidence_sha256"][f"{base}/{name}"])
        by_start = {r["start"]: r for r in rows}
        for i, w in enumerate(records["windows"]):
            row = by_start[int(w["start"], 16)]
            self.assertEqual(row["id"], f"node115-i3914-l1-shared-address-set-{row['start']:x}")
            self.assertEqual((row["target"], row["component"]), ("node115", "l1-shared"))
            self.assertEqual(row["end"], int(w["end"], 16))
            self.assertEqual(row["target_body_sha256"], w["target_body_sha256"])
            self.assertEqual(row["source"], {"path": f"{base}/body.bin", "encoding": "binary",
                                             "offset": w["body_offset"], "length": 968,
                                             "body_sha256": w["source_body_sha256"]})
            self.assertEqual(row["evidence"], f"{base}/records.json")
            self.assertEqual(row["relocations"], {"path": row["evidence"],
                                                  "pointer": ["windows", i, "relocations"]})
            self.assertEqual(len(w["relocations"]), 13)
            self.assertTrue(w["comparison"]["relocation_qualified"])

    def test_unrecognized_layouts_rejected(self):
        check = runpy.run_path(str(PACKET / "verify.py"))["verify_layout"]
        saved = (PACKET / "body.bin").read_bytes()
        check(saved, saved)
        for offset in (0, 0x89, 968 + 0xd6, len(saved) - 1):
            changed = bytearray(saved)
            changed[offset] ^= 1
            with self.assertRaisesRegex(ValueError, "unrecognized probe layout"):
                check(changed, saved)
            with self.assertRaisesRegex(ValueError, "archived probe drift"):
                check(saved, changed)


if __name__ == "__main__":
    unittest.main()
