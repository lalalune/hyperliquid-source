import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-batch-runner"
sys.path.insert(0, str(REPO / "research/work-items/RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
from dispatch import Target

PREFIX = "node115-fp-abci-batch-runner-"
RUNNERS = {0x5486610: 263, 0x54864A0: 366}
NOT_EQUAL = {"0x564b5f0", "0x564bab0", "0x5820a90", "0x5865d80", "0x5867480", "0x58679a0", "0x5868030",
             "0x5951270", "0x59557a0", "0x5b1b250", "0x5b232a0"}
# They share a source body with a registered window but reach other callees.
RETIRED = {0x59618E0, 0x5B324B0}


def sha(data):
    return hashlib.sha256(data).hexdigest()


class AbciBatchRunner115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = Target()
        cls.data = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        cls.windows = byte_progress.load_registry(REPO)["windows"]

    def test_bodies_match_target_and_reject_corruption(self):
        self.assertEqual(sha(self.target.data), self.data["target_sha256"])
        self.assertEqual(self.data["target_sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(len(self.data["records"]), 18)
        self.assertEqual(sum(r["end"] - r["start"] for r in self.data["records"]), 4594)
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
                    self.assertTrue(f["effective_va"] in NOT_EQUAL, f)

    def test_constants_are_read_and_equal_target(self):
        seen = []
        for r in self.data["records"]:
            for f in (f for f in r["links"] if "constant" in f):
                va = int(f["effective_va"], 16)
                path, line, col = f["constant"].rsplit(":", 2)
                size, *place = struct.unpack("<QII", self.target.read(va + 8, 16))
                self.assertEqual((self.target.read(self.target.relative[va], size).decode(), *place), (path, int(line), int(col)))
                seen.append((r["start"], f["constant"].split("/library/")[-1].split("/z_vendor/")[-1]))
        self.assertEqual(seen, [(0x5B17360, t) for t in (
            "core/src/slice/index.rs:1020:51", "core/src/slice/index.rs:1031:55", "rayon/src/vec.rs:171:34")])

    def test_only_the_second_runner_calls_the_histogram(self):
        for r in self.data["records"]:
            if r["role"] == "run":
                self.assertEqual(r["end"] - r["start"], RUNNERS[r["start"]])
                calls = [f["effective_va"] for f in r["links"]].count("0x5b2a130")
                self.assertEqual(calls, int(r["start"] == 0x54864A0))

    def test_controls_are_rejected(self):
        self.assertEqual(len(self.data["controls"]), 6)
        starts = {r["start"]: r["end"] - r["start"] for r in self.data["records"]}
        for c in self.data["controls"]:
            self.assertEqual(starts[int(c["start"], 16)], c["native_bytes"])

    def test_windows_are_disjoint_and_dependency_tagged(self):
        mine = {w["start"]: w for w in self.windows if w["id"].startswith(PREFIX)}
        self.assertEqual(set(mine), {r["start"] for r in self.data["records"]} - RETIRED)
        for r in self.data["records"]:
            if r["start"] in RETIRED:
                continue
            over = [o for o in self.windows if o["target"] == "node115" and o["start"] < r["end"] and o["end"] > r["start"]]
            self.assertEqual([(o["start"], o["end"]) for o in over], [(r["start"], r["end"])])
            w = mine[r["start"]]
            self.assertEqual(w["component"], "abci")
            if r["role"] == "run":
                self.assertNotIn("dependency", w)
            else:
                self.assertIn(w["dependency"], ("rust-core", "rust-alloc", "vendored-crates"))
            self.assertEqual(over[0]["id"], w["id"])


if __name__ == "__main__":
    unittest.main()
