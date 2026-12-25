"""Offline checks of the duplicate-key IndexMap visitors at 0x2b5c070 (RE-001 3906)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-dupkey-visitors-p02"
spec = importlib.util.spec_from_file_location("foundation_dupkey_visitors_p02", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class DupkeyVisitorsP02(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_census(self):
        c = json.loads((PACKET / "census.json").read_text())
        self.assertEqual([w["start"] for w in c["windows"]], [0x2b5c070])
        self.assertEqual((c["total_bytes"], c["total_raw_equal_bytes"]), (880, 786))
        self.assertTrue(all(w["relocation_qualified"] for w in c["windows"]))

    def test_bodies_and_shard(self):
        c = json.loads((PACKET / "census.json").read_text())
        live = json.loads(verify.SHARD.read_text())
        live["windows"] = [w.get("prior_candidate") or w for w in live["windows"]]
        self.assertEqual(live, verify.shard(c))
        img = verify.Image()
        pool = (PACKET / "bodies.bin").read_bytes()
        for w in c["windows"]:
            body = pool[w["offset"]:w["offset"] + w["length"]]
            tb = img.read(w["start"], w["length"])
            self.assertTrue(verify.byte_progress.compare(body, tb, w["relocations"])["relocation_qualified"])
            self.assertEqual(hashlib.sha256(tb).hexdigest(), w["target_body_sha256"])

    def test_registered_once(self):
        for va in (0x2b5c070,):
            rows = [w for p in sorted((ROOT / "research/byte-windows").glob("*.json"))
                    for w in json.loads(p.read_text())["windows"] if w["start"] == va and w["target"] == "node115"]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["component"], "foundation")


if __name__ == "__main__":
    unittest.main()
