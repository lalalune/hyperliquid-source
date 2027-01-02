import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-outcome-map-insert"
sys.path.insert(0, str(REPO / "research/work-items/RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
from dispatch import Target

PREFIX = "node115-fp-abci-outcome-map-insert-"
# Registered first as node115-deps-wave-copies-51ef230.
ELSEWHERE = {0x51EF230}
STAND_INS = {"0x5b232a0"}
CAPACITY_CHECK = "assertion failed: idx < CAPACITY"


def sha(data):
    return hashlib.sha256(data).hexdigest()


class AbciOutcomeMapInsert115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = Target()
        cls.data = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        cls.windows = byte_progress.load_registry(REPO)["windows"]

    def test_bodies_match_target_and_reject_corruption(self):
        self.assertEqual(sha(self.target.data), self.data["target_sha256"])
        self.assertEqual(self.data["target_sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(len(self.data["records"]), 5)
        self.assertEqual(sum(r["end"] - r["start"] for r in self.data["records"]), 8836)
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
                    self.assertTrue(f["effective_va"] in STAND_INS, f)

    def test_constants_are_read_and_equal_target(self):
        for r in self.data["records"]:
            texts = [f["constant"] for f in r["links"] if "constant" in f]
            for f in (f for f in r["links"] if "constant" in f):
                va, text = int(f["effective_va"], 16), f["constant"]
                if text.startswith("/rustc/"):
                    path, line, col = text.rsplit(":", 2)
                    size, *place = struct.unpack("<QII", self.target.read(va + 8, 16))
                    self.assertEqual((self.target.read(self.target.relative[va], size).decode(), *place), (path, int(line), int(col)))
                else:
                    self.assertTrue(text.startswith("assertion failed: "))
                    self.assertEqual(self.target.read(va, len(text)).decode(), text)
            self.assertEqual(CAPACITY_CHECK in texts, r["role"] != "bundle_vec_drop")

    def test_each_entry_calls_its_own_recursion(self):
        calls = {r["start"]: {f["effective_va"] for f in r["links"]} for r in self.data["records"]}
        self.assertIn("0x1ca1b90", calls[0x26DDC70])
        self.assertIn("0x4c71540", calls[0x51EF230])

    def test_controls_are_rejected(self):
        self.assertEqual(len(self.data["controls"]), 6)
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
            self.assertEqual(w["component"], "abci")
            self.assertEqual(w["dependency"], "rust-core" if r["role"] == "bundle_vec_drop" else "rust-alloc")
            self.assertEqual(over[0]["id"], w["id"])


if __name__ == "__main__":
    unittest.main()
