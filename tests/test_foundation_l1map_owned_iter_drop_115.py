"""Offline checks of the owning L1Map iterator drop copies (RE-001 3906)."""
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-l1map-owned-iter-drop"
spec = importlib.util.spec_from_file_location("foundation_l1map_owned_iter_drop", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class OwnedIterDrop(unittest.TestCase):
    def test_census(self):
        c = json.loads((PACKET / "census.json").read_text())
        self.assertEqual([w["start"] for w in c["windows"]], [0x29e94b0, 0x3cf7320, 0x4355680])
        self.assertEqual((c["total_bytes"], c["total_raw_equal_bytes"]), (654, 564))
        for w in c["windows"]:
            eq = [x["callee_equal"] for x in w["callees"] if "callee_equal" in x]
            self.assertEqual((eq.count(True), eq.count(False)), (0, 4))

    def test_bodies_and_shard(self):
        c = json.loads((PACKET / "census.json").read_text())
        live = json.loads(verify.SHARD.read_text())
        # RE-001-i3906-foundation-relocations-wave4 may re-register a window; this packet's own row is then its prior_candidate.
        for i, row in enumerate(live["windows"]):
            if "agy-foundation-relocation-fields" in str(row.get("evidence", "")) and isinstance(row.get("prior_candidate"), dict):
                row = row["prior_candidate"]
                live["windows"][i] = row
            if "foundation-relocations-wave4" in row["evidence"]:
                prior = row["prior_candidate"]
                for field in ("id", "start", "end", "target", "target_body_sha256"):
                    self.assertEqual(row[field], prior[field])
                live["windows"][i] = prior
        self.assertEqual(live, verify.shard(c))
        img = verify.Image()
        pool = (PACKET / "bodies.bin").read_bytes()
        for w in c["windows"]:
            body = pool[w["offset"]:w["offset"] + w["length"]]
            offs = [r["offset"] for r in w["relocations"]]
            tb = img.read(w["start"], w["length"])
            self.assertTrue(verify.masked_equal(body, offs, tb))
            bad = bytearray(body)
            bad[0] ^= 0xff
            self.assertFalse(verify.masked_equal(bytes(bad), offs, tb))


if __name__ == "__main__":
    unittest.main()
