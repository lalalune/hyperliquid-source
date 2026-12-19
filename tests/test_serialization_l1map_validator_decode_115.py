import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-l1map-validator-decode"
TARGET = ROOT / "artifacts/node/115/hl-node"
WID = "node115-dep-alloc-re005-l1map-dedup-by-5b2d7c0"


class L1MapValidatorDecode115(unittest.TestCase):
    def test_records(self):
        d, p = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual((d["start"], d["end"], d["raw_equal_bytes"], d["relocations"]), (0x5B2D7C0, 0x5B2D9B3, 499, []))
        self.assertEqual((p["start"], p["end"], p["source_length"]), (0x4DE6040, 0x4DE6205, 452))
        self.assertEqual(p["residual"]["target_got_slot"], "0x64e8668")
        self.assertEqual(p["suffix_non_relocation_difference_offsets"], [388])
        self.assertEqual((PACKET / "bodies.bin").stat().st_size, 951)

    def test_registered_once(self):
        hits, decode = [], []
        for f in sorted((ROOT / "research/byte-windows").glob("*.json")):
            for w in json.loads(f.read_text())["windows"]:
                if w.get("target") != "node115":
                    continue
                if w["start"] < 0x5B2D9B3 and 0x5B2D7C0 < w["end"]:
                    hits.append(w["id"])
                if w["start"] < 0x4DE6205 and 0x4DE6040 < w["end"]:
                    decode.append(w)
        self.assertEqual(hits, [WID])
        # This packet leaves the partial decode 0x4de6040 unregistered. Another packet
        # may register the exact FDE (433e8574ac, RE-005-node115-serialization-paired-maps).
        rel = PACKET.relative_to(ROOT).as_posix()
        for w in decode:
            self.assertEqual((w["start"], w["end"]), (0x4DE6040, 0x4DE6205), w["id"])
            self.assertFalse(w["evidence"].startswith(rel + "/"), w["id"])
            self.assertFalse(w["source"]["path"].startswith(rel + "/"), w["id"])
        self.assertLessEqual(len(decode), 1)

    def test_log(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("NEGATIVE decode body .map(Self::from): 427 B", log)
        self.assertIn("NEGATIVE dedup closure without swap: out-of-line dedup_by 268 B", log)
        self.assertIn("CHECK OK", log)

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_check(self):
        out = subprocess.run([sys.executable, str(PACKET / "rebuild.py"), "--check"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("0x5b2d7c0 Vec::dedup_by: 499 B, 499 raw-equal, 0 relocations", out)
        self.assertIn("all 358 non-relocation bytes equal", out)


if __name__ == "__main__":
    unittest.main()
