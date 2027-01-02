import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-agy-infoapi-profiled-reads-1"
SHARD = ROOT / "research/byte-windows/agy-infoapi-profiled-reads-1.json"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
from elf_index import sections


class TestAgyInfoApiProfiledReads1(unittest.TestCase):
    def test_committed_and_controls(self):
        res = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py")],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        self.assertIn("PASS committed evidence", res.stdout)
        ctrl = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        self.assertIn("PASS controls", ctrl.stdout)

    def test_shard_registered_and_relocation_qualified(self):
        shard = json.loads(SHARD.read_text(encoding='utf-8'))
        self.assertEqual(len(shard["windows"]), 5)
        reg = byte_progress.load_registry(ROOT)
        by_id = {w["id"]: w for w in reg["windows"]}
        image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        secs = sections(image)
        bodies = (PACKET / "bodies.bin").read_bytes()
        records = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        total = 0
        pkt_bin = str((PACKET / "bodies.bin").relative_to(ROOT))
        for idx, w in enumerate(shard["windows"]):
            self.assertIn(w["id"], by_id)
            orig = w
            while orig["source"]["path"] != pkt_bin and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig["source"]["path"], pkt_bin)
            self.assertEqual((w["start"], w["end"], w["target_body_sha256"]),
                             (orig["start"], orig["end"], orig["target_body_sha256"]))
            start, end = w["start"], w["end"]
            sz = end - start
            src_off = orig["source"]["offset"]
            src_code = bodies[src_off:src_off + sz]
            sec = next(s for s in secs if s["address"] and s["address"] <= start and end <= s["address"] + s["size"])
            tgt_off = start - sec["address"] + sec["offset"]
            tgt_code = image[tgt_off:tgt_off + sz]
            fields = records["windows"][idx]["compiler"]["fields"]
            ev = byte_progress.compare(src_code, tgt_code, fields)
            self.assertTrue(ev["relocation_qualified"], f"{w['id']} failed relocation_qualified")
            self.assertEqual(ev["non_relocation_difference_offsets"], [])
            total += sz
        self.assertEqual(total, 10335)


if __name__ == "__main__":
    unittest.main()
