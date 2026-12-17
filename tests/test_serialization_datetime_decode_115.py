import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-datetime-decode"
TARGET = ROOT / "artifacts/node/115/hl-node"
WID = "node115-fp-re005-datetime-decode-4ece880"


class DateTimeDecode115(unittest.TestCase):
    def test_records(self):
        rec = json.loads((PACKET / "records.json").read_text())["records"][0]
        self.assertEqual((rec["start"], rec["end"]), (0x4ECE880, 0x4ECEAC3))
        self.assertEqual((rec["equal_non_relocation_bytes"], rec["non_relocation_bytes"], rec["raw_equal_bytes"]), (551, 551, 554))
        dests = sorted(r.get("got_slot_relative_to", r["target_field_destination"]) for r in rec["relocations"])
        self.assertEqual(dests, sorted(["0x5659e00", "0x5821150", "0x1628f50", "0x1689590", "0x1688a20", "0x448063", "0x141e3a0"]))
        self.assertEqual((PACKET / "bodies.bin").stat().st_size, 579)

    def test_registered_once(self):
        hits = []
        for f in sorted((ROOT / "research/byte-windows").glob("*.json")):
            for w in json.loads(f.read_text())["windows"]:
                if w.get("target") == "node115" and w["start"] < 0x4ECEAC3 and 0x4ECE880 < w["end"]:
                    hits.append((f.name, w["id"], w["component"]))
        self.assertEqual(hits, [("fp-serialization.json", WID, "serialization")])

    def test_log(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("NEGATIVE ok_or_else instead of match: 583 B", log)
        self.assertIn("NEGATIVE separate i64 and u32 decodes instead of the (i64, u32) tuple: 512 B", log)
        self.assertIn("CHECK OK: 0x4ece880..0x4eceac3 579 B, 554 raw-equal, 551/551", log)

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_check(self):
        out = subprocess.run([sys.executable, str(PACKET / "rebuild.py"), "--check"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("CHECK OK: 0x4ece880..0x4eceac3 579 B, 554 raw-equal, 551/551 non-relocation bytes equal", out)
        self.assertIn("template bytes equal: 30", out)


if __name__ == "__main__":
    unittest.main()
