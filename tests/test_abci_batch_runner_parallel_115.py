import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-batch-runner-parallel"
SOURCE = REPO / "research/work-items/RE-009-node115-abci-batch-runner/probe/run.rs"
sys.path.insert(0, str(REPO / "research/work-items/RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
from dispatch import Target

PREFIX = "node115-fp-abci-parallel-runner-"
RUNNER = 0x22ED710


def sha(data):
    return hashlib.sha256(data).hexdigest()


class AbciBatchRunnerParallel115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = Target()
        cls.data = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        cls.windows = byte_progress.load_registry(REPO)["windows"]
        cls.records = {r["start"]: r for r in cls.data["records"]}
        cls.compared = [r for part in ("records", "other_copies", "already_registered") for r in cls.data[part]]

    def test_bodies_match_target_and_reject_corruption(self):
        self.assertEqual(sha(self.target.data), "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(self.data["target_sha256"], sha(self.target.data))
        self.assertEqual([(len(self.data[part]), sum(r["end"] - r["start"] for r in self.data[part]))
                          for part in ("records", "other_copies", "already_registered")], [(45, 13967), (9, 3738), (5, 916)])
        for r in self.compared:
            with self.subTest(start=hex(r["start"])):
                native = self.target.body(r["start"])
                body = self.blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
                self.assertEqual(len(native), r["end"] - r["start"])
                self.assertEqual((sha(native), sha(body)), (r["target_body_sha256"], r["source_body_sha256"]))
                self.assertTrue(byte_progress.compare(body, native, r["relocations"])["relocation_qualified"])
                bad = bytes([body[0] ^ 1]) + body[1:]
                self.assertFalse(byte_progress.compare(bad, native, r["relocations"])["relocation_qualified"])

    def test_source_is_the_committed_probe_of_the_first_two_runners(self):
        self.assertEqual(sha(SOURCE.read_bytes()), self.data["source_sha256"])

    def test_every_relocation_destination(self):
        for r in self.compared:
            native = self.target.body(r["start"])
            self.assertEqual([f["offset"] for f in r["links"]], [f["offset"] for f in r["relocations"]])
            for f, reloc in zip(r["links"], r["relocations"]):
                at = f["offset"]
                va = r["start"] + at - reloc["addend"] + int.from_bytes(native[at:at + 4], "little", signed=True)
                self.assertEqual(hex(va), f["effective_va"])
                if "destination" in f:
                    self.assertEqual(hex(self.target.relative[va]), f["destination"])
                if "location" in f:
                    path, line, column = f["location"].rsplit(":", 2)
                    size, *place = struct.unpack("<QII", self.target.read(va + 8, 16))
                    self.assertEqual((self.target.read(self.target.relative[va], size).decode(), place), (path, [int(line), int(column)]))

    def test_one_symbol_for_each_destination(self):
        names = {}
        for r in self.compared:
            for f in r["links"]:
                names.setdefault(f["effective_va"], set()).add(f["source_symbol"].removeprefix(".text.").split("$LT$")[0])
        for va, found in names.items():
            if int(va, 16) in self.target.fdes:
                self.assertEqual(len(found), 1, (va, found))

    def test_a_source_body_takes_credit_for_one_set_of_destinations(self):
        links = {}
        for r in self.data["records"]:
            reached = [f.get("destination") or f["effective_va"] for f in r["links"]]
            self.assertEqual(links.setdefault(r["source_offset"], reached), reached)
        for r in self.data["other_copies"]:
            self.assertNotEqual(links[r["source_offset"]], [f.get("destination") or f["effective_va"] for f in r["links"]])

    def test_runner_is_called_once_and_calls_no_histogram(self):
        r = self.records[RUNNER]
        self.assertEqual(r["direct_callers"], ["0x2d23610"])
        called = [f["effective_va"] for f in r["links"]]
        self.assertNotIn("0x5b2a130", called)
        for va in (0x5C842E0, 0x2CCDBF0, 0x2706500, 0x24726C0):  # clock, parallel collect, per-batch fold, tree drop
            self.assertIn(hex(va), called)

    def test_controls_are_rejected(self):
        self.assertEqual([c["control"] for c in self.data["controls"]],
                         ["no start time", "refused users in a vector", "first pass on one thread", "success tag one lower", "sixteen-byte index"])

    def test_windows_are_disjoint_and_only_the_runner_is_first_party(self):
        mine = {w["start"]: w for w in self.windows if w["id"].startswith(PREFIX)}
        self.assertEqual(set(mine), set(self.records))
        for start, r in self.records.items():
            over = [o for o in self.windows if o["target"] == "node115" and o["start"] < r["end"] and o["end"] > start]
            self.assertEqual([(o["id"], o["end"]) for o in over], [(mine[start]["id"], r["end"])])
            if start == RUNNER:
                self.assertNotIn("dependency", mine[start])
            else:
                self.assertIn(mine[start]["dependency"], ("rust-core", "rust-alloc", "vendored-crates"))


if __name__ == "__main__":
    unittest.main()
