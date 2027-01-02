import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-line-count-watch"
sys.path.insert(0, str(REPO / "research/work-items/RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
from dispatch import Target

PREFIX = "node115-fp-abci-line-count-watch-"
THREAD, CHECK, READER = 0x2C7D950, 0x1563BC0, 0x1502320
TAGS = {THREAD: None, CHECK: None, READER: None, 0x2C7BB80: "rust-std", 0x2D47E30: "rust-std", 0x5A8BD70: "rust-alloc"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


class AbciLineCountWatch115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = Target()
        cls.data = json.loads((PACKET / "compiled.json").read_text(encoding='utf-8'))
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        cls.windows = byte_progress.load_registry(REPO)["windows"]
        cls.records = {r["start"]: r for r in cls.data["records"]}

    def source(self, r):
        return self.blob[r["source_offset"]:r["source_offset"] + r["source_length"]]

    def test_bodies_match_target_and_reject_corruption(self):
        self.assertEqual(sha(self.target.data), "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(self.data["target_sha256"], sha(self.target.data))
        self.assertEqual((set(self.records), sum(r["end"] - r["start"] for r in self.data["records"])), (set(TAGS), 1239))
        for start, r in self.records.items():
            with self.subTest(start=hex(start)):
                native, body = self.target.body(start), self.source(r)
                self.assertEqual(len(native), r["end"] - start)
                self.assertEqual((sha(native), sha(body)), (r["target_body_sha256"], r["source_body_sha256"]))
                self.assertTrue(byte_progress.compare(body, native, r["relocations"])["relocation_qualified"])
                bad = bytes([body[0] ^ 1]) + body[1:]
                self.assertFalse(byte_progress.compare(bad, native, r["relocations"])["relocation_qualified"])

    def test_every_relocation_destination(self):
        for start, r in self.records.items():
            native = self.target.body(start)
            self.assertEqual([f["offset"] for f in r["links"]], [f["offset"] for f in r["relocations"]])
            for f, reloc in zip(r["links"], r["relocations"]):
                at = f["offset"]
                va = start + at - reloc["addend"] + int.from_bytes(native[at:at + 4], "little", signed=True)
                self.assertEqual(hex(va), f["effective_va"])
                if "destination" in f:
                    self.assertEqual(hex(self.target.relative[va]), f["destination"])

    def test_interval_and_suffix(self):
        self.assertIn(b"\x41\xbf\x3c\x00\x00\x00", self.source(self.records[THREAD]))  # mov r15d, 60
        self.assertIn(".tolerance", [f.get("constant") for f in self.records[CHECK]["links"]])

    def test_caller_locations_are_bound_but_not_claimed_equal(self):
        for va, line, column in ((0x63FE4B0, 388, 11), (0x63FE4C8, 391, 29)):
            size, *place = struct.unpack("<QII", self.target.read(va + 8, 16))
            self.assertEqual((self.target.read(self.target.relative[va], size), place), (b"base/src/u.rs", [line, column]))
            link, = [f for f in self.records[CHECK]["links"] if f["effective_va"] == hex(va)]
            self.assertEqual((link["location"], link["constant_equal"]), ("base/src/u.rs:%d:%d" % (line, column), False))

    def test_chain_from_the_spawn_to_the_check(self):
        spawned = json.loads((REPO / "research/work-items/RE-009-node115-abci-state-decode-thread/compiled.json").read_text(encoding='utf-8'))
        before = {r["start"]: r for r in spawned["records"]}
        self.assertEqual(before[0x2D47710]["direct_callers"], ["0x2aeaef0", "0x2cb6500"])
        self.assertIn(["0x2df41c0", "0x2dd5f80"], [f.get("vtable") for f in before[0x2D47710]["links"]])
        chain = [0x2DD5F80, 0x2CF8EF0, 0x2D47E30, 0x2C7BB80, THREAD]
        for caller, callee in zip(chain, chain[1:]):
            links = {**before, **self.records}[caller]["links"]
            self.assertIn(hex(callee), [f.get("effective_va") for f in links])
        self.assertIn(hex(CHECK), [f.get("destination") for f in self.records[THREAD]["links"]])
        self.assertIn(hex(READER), [f.get("destination") for f in self.records[CHECK]["links"]])

    def test_controls_are_rejected(self):
        self.assertEqual([c["control"] for c in self.data["controls"]],
                         ["another interval", "path locked during the check", "tolerance read after a failed count",
                          "tolerance not trimmed", "text trimmed at the end only"])

    def test_windows_are_disjoint_and_tagged(self):
        mine = {w["start"]: w for w in self.windows if w["id"].startswith(PREFIX)}
        self.assertEqual({a: w.get("dependency") for a, w in mine.items()}, TAGS)
        for start, r in self.records.items():
            over = [o for o in self.windows if o["target"] == "node115" and o["start"] < r["end"] and o["end"] > start]
            self.assertEqual([(o["id"], o["end"]) for o in over], [(mine[start]["id"], r["end"])])


if __name__ == "__main__":
    unittest.main()
