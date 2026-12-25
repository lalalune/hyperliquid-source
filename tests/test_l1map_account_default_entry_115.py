"""L1Map account entries with a copied default: saved bodies against node #115."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry

PACKET = "research/work-items/RE-001-node115-l1map-account-default-entry"
spec = importlib.util.spec_from_file_location("verify_l1map_account_default_entry", ROOT / PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class L1MapAccountDefaultEntry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = verify.Node()
        cls.census = json.loads((ROOT / PACKET / "census.json").read_bytes())
        cls.bodies = (ROOT / PACKET / "bodies.bin").read_bytes()

    def test_bodies_match_and_every_flipped_bit_is_rejected(self):
        starts = [r["start"] for r in self.census["records"]]
        self.assertEqual(starts, [66164960, 66163312])
        report = verify.check(self.node, self.census, self.bodies)
        self.assertEqual(sum("bit flips rejected" in line for line in report), len(starts))

    def test_wrong_target_is_rejected(self):
        for r in self.census["records"]:
            code = self.bodies[r["source_offset"]:][:r["end"] - r["start"]]
            shifted = self.node.read(r["start"] + 1, len(code))
            self.assertFalse(compare(code, shifted, r["relocations"])["relocation_qualified"])

    def test_registered_windows_cite_these_bodies(self):
        records = {r["start"]: r for r in self.census["records"]}
        for w in load_registry(ROOT)["windows"]:
            if w["evidence"] == PACKET + "/census.json":
                r, s = records[w["start"]], w["source"]
                self.assertEqual((w["end"], s["offset"], s["body_sha256"]), (r["end"], r["source_offset"], r["source_body_sha256"]))
                body = self.bodies[s["offset"]:][:s["length"]]
                self.assertEqual(hashlib.sha256(body).hexdigest(), s["body_sha256"])


if __name__ == "__main__":
    unittest.main()
