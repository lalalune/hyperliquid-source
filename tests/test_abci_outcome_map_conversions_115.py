import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-outcome-map-conversions"
sys.path.insert(0, str(REPO / "research/work-items/RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
from dispatch import Target

PREFIX = "node115-fp-abci-outcome-conversions-"
# Registered first by RE-001-node115-upper-twins-5 and RE-001-node115-alt-l1map-rows.
# 0x5b13cb0 moved here after the upper-twins-5 window was retired under rule (h).
ELSEWHERE = {0x5B759A0, 0x57FB600}
STAND_INS = {"0x230f410", "0x2308120", "0x5b1b250", "0x231e050", "0x51e62a0", "0x51ef230"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


class AbciOutcomeMapConversions115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = Target()
        cls.data = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        cls.windows = byte_progress.load_registry(REPO)["windows"]

    def test_bodies_match_target_and_reject_corruption(self):
        self.assertEqual(sha(self.target.data), self.data["target_sha256"])
        self.assertEqual(self.data["target_sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(len(self.data["records"]), 35)
        self.assertEqual(sum(r["end"] - r["start"] for r in self.data["records"]), 14418)
        for r in self.data["records"]:
            with self.subTest(start=hex(r["start"])):
                native = self.target.body(r["start"])
                self.assertEqual(len(native), r["end"] - r["start"])
                body = self.blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
                self.assertEqual(sha(native), r["target_body_sha256"])
                self.assertEqual(sha(body), r["source_body_sha256"])
                self.assertTrue(byte_progress.compare(body, native, r["relocations"])["relocation_qualified"])
                bad = bytearray(body)
                bad[0] ^= 1
                self.assertFalse(byte_progress.compare(bytes(bad), native, r["relocations"])["relocation_qualified"])

    def test_every_relocation_destination(self):
        for r in self.data["records"]:
            self.assertEqual([f["offset"] for f in r["links"]], [f["offset"] for f in r["relocations"]])
            native = self.target.body(r["start"])
            for f in r["links"]:
                at = f["offset"]
                va = r["start"] + at + 4 + int.from_bytes(native[at:at + 4], "little", signed=True)
                self.assertEqual(hex(va), f["effective_va"])
                if "destination" in f:
                    self.assertEqual(hex(self.target.relative[va]), f["destination"])
                if f.get("callee_body_equal") is False:
                    self.assertTrue(f["effective_va"] in STAND_INS or f["source_symbol"] == "release_item", f)

    def test_insert_shares_one_panic_location(self):
        row, = [r for r in self.data["records"] if r["role"] == "second_insert"]
        found = [f for f in row["links"] if f.get("constant", "").startswith("#115 ")]
        self.assertEqual({(f["effective_va"], f["constant"]) for f in found}, {("0x649cc08", "#115 base/src/l1_map/entry.rs:64:17")})
        self.assertEqual((len(found), len({f["source_symbol"] for f in found})), (2, 1))

    def test_controls_are_rejected(self):
        self.assertEqual(len(self.data["controls"]), 8)
        starts = {r["start"]: r["end"] - r["start"] for r in self.data["records"]}
        for c in self.data["controls"]:
            self.assertEqual(starts[int(c["start"], 16)], c["native_bytes"])

    def test_windows_are_disjoint_and_dependency_tagged(self):
        mine = {w["start"]: w for w in self.windows if w["id"].startswith(PREFIX)}
        self.assertEqual(set(mine), {r["start"] for r in self.data["records"]} - ELSEWHERE)
        for r in self.data["records"]:
            over = [o for o in self.windows if o["target"] == "node115" and o["start"] < r["end"] and o["end"] > r["start"]]
            self.assertEqual([(o["start"], o["end"]) for o in over], [(r["start"], r["end"])])
            if r["start"] in ELSEWHERE:
                continue
            w = mine[r["start"]]
            if r["role"] == "second_insert":
                self.assertEqual((w["component"], w.get("dependency")), ("foundation", None))
            else:
                self.assertEqual(w["component"], "abci" if r["only_apply_block"] else "foundation")
                self.assertIn(w["dependency"], ("rust-core", "rust-alloc"))
            self.assertEqual(over[0]["id"], w["id"])


if __name__ == "__main__":
    unittest.main()
