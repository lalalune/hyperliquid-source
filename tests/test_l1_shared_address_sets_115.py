"""RE-010 #3914: node #115 address-set initialisers 0x46e7ff0/0x46e83c0/0x46e87c0 rebuild outside relocation fields."""
import hashlib
import json
import runpy
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from registry_history import packet_row  # noqa: E402
PACKET = ROOT / "research/work-items/RE-010-node115-chain-ext-address-sets"


class AddressSetIdentity115Tests(unittest.TestCase):
    def test_packet_replays(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]),
                         [["set1", 968, 916, 916], ["set2", 968, 916, 916], ["set3", 968, 916, 916]])

    def test_registry_rows(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        rows = [w for w in reg["windows"] if w["id"].startswith("node115-i3914-l1-shared-address-set-")]
        self.assertEqual(sorted((w["start"], w["end"]) for w in rows),
                         [(0x46e7ff0, 0x46e83b8), (0x46e83c0, 0x46e8788), (0x46e87c0, 0x46e8b88)])
        records = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        base = PACKET.relative_to(ROOT).as_posix()
        for name in ("records.json", "body.bin"):
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(),
                             reg["evidence_sha256"][f"{base}/{name}"])
        by_start = {r["start"]: packet_row(self, r, PACKET.name) for r in rows}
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
        verifier = runpy.run_path(str(PACKET / "verify.py"))
        check = verifier["verify_layout"]
        saved = (PACKET / "body.bin").read_bytes()
        check(saved, saved)
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            linked = b"".join(verifier["build"](Path(tmp)))
        check(linked, saved)
        offsets = {0, 0x89, 968 + 0xd6, len(saved) - 1}
        for i, (_, start, _, rodata) in enumerate(verifier["WINDOWS"]):
            for field in verifier["rows_for"](start, rodata):
                offsets.update(i * 968 + field["offset"] + byte for byte in range(field["width"]))
        for candidate in (saved, linked):
            for offset in sorted(offsets):
                with self.subTest(layout=hashlib.sha256(candidate).hexdigest(), offset=offset):
                    changed = bytearray(candidate)
                    changed[offset] ^= 1
                    with self.assertRaisesRegex(ValueError, "unrecognized probe layout"):
                        check(changed, saved)
        for offset in sorted(offsets):
            changed = bytearray(saved)
            changed[offset] ^= 1
            with self.assertRaisesRegex(ValueError, "archived probe drift"):
                check(linked, changed)


if __name__ == "__main__":
    unittest.main()
