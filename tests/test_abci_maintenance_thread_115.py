import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-maintenance-thread"
sys.path.insert(0, str(REPO / "research/work-items/RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
from dispatch import Target

PREFIX = "node115-fp-abci-maintenance-thread-"
SIZES = {"spawn": 1894, "packet_drop": 614, "thread_main": 445, "closure_drop": 126}
# Registered first by node115-i3929-hse-*.
ELSEWHERE = {0x2DEFF30, 0x2DF41C0}
SYMBOL_ONLY = {"0x22f30d0", "0x57d0b70", "0x56266a0"}
SPAWNS = {0x2D46820: (0x6451280, 0x2DEFF30, 0x2DD4F10), 0x56141F0: (0x64AA788, 0x562DE30, 0x561F970),
          0x56150D0: (0x64AA7C8, 0x562DE30, 0x5620120)}
# They share a source body with a registered window but reach other callees.
RETIRED = {0x2E05B40, 0x56141F0, 0x56150D0, 0x56438E0}


def sha(data):
    return hashlib.sha256(data).hexdigest()


class AbciMaintenanceThread115(unittest.TestCase):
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
        self.assertEqual((len(self.records), sum(r["end"] - r["start"] for r in self.data["records"])), (12, 9237))
        for start, r in self.records.items():
            with self.subTest(start=hex(start)):
                native, body = self.target.body(start), self.source(r)
                self.assertEqual((len(native), r["end"] - start), (SIZES[r["role"]],) * 2)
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
                value = int.from_bytes(native[at:at + 4], "little", signed=True)
                if f["kind"] == 23:
                    self.assertEqual((value, value - reloc["addend"]), (f["thread_offset"], -1120))
                    continue
                va = start + at - reloc["addend"] + value
                self.assertEqual(hex(va), f["effective_va"])
                if "destination" in f:
                    self.assertEqual(hex(self.target.relative[va]), f["destination"])
                if f.get("callee_body_equal", True) is not True:
                    self.assertIn(f["effective_va"], SYMBOL_ONLY)

    def test_wrong_thread_offset_is_rejected(self):
        r = self.records[0x2DD4F10]
        fields = [dict(f, **({"tls_offset": -1112} if f["kind"] == 23 else {})) for f in r["relocations"]]
        with self.assertRaises(ValueError):
            byte_progress.compare(self.source(r), self.target.body(0x2DD4F10), fields)

    def test_vtables_tie_each_spawn_to_its_thread(self):
        for start, (table, drop, main) in SPAWNS.items():
            links = [f for f in self.records[start]["links"] if "vtable" in f]
            self.assertEqual([(f["effective_va"], f["vtable"]) for f in links], [(hex(table), [hex(drop), hex(main)])])
            self.assertEqual((self.target.relative[table], self.target.relative[table + 24]), (drop, main))
            self.assertEqual(struct.unpack("<QQ", self.target.read(table + 8, 16)), (0x38, 8))
            self.assertIn("0x4d98c40", [f.get("destination") for f in self.records[main]["links"]])

    def test_constants_are_equal_target(self):
        texts = set()
        for r in self.data["records"]:
            for f in (f for f in r["links"] if "constant" in f):
                va, text = int(f["effective_va"], 16), f["constant"]
                at = self.target.relative[va] if va == 0x64C2FB8 else va
                self.assertEqual(self.target.read(at, len(text)).decode(), text)
                texts.add(text)
        self.assertEqual(texts, {"file name contained an unexpected NUL byte",
                                 "fatal runtime error: thread result panicked on drop, aborting\n"})

    def test_controls_are_rejected(self):
        self.assertEqual(len(self.data["controls"]), 4)
        for c in self.data["controls"]:
            self.assertNotIn(c["native_bytes"], c["body_bytes"])

    def test_windows_are_disjoint_and_dependency_tagged(self):
        mine = {w["start"]: w for w in self.windows if w["id"].startswith(PREFIX)}
        self.assertEqual(set(mine), set(self.records) - ELSEWHERE - RETIRED)
        for start, r in self.records.items():
            if start in RETIRED:
                continue
            over = [o for o in self.windows if o["target"] == "node115" and o["start"] < r["end"] and o["end"] > start]
            self.assertEqual([(o["start"], o["end"]) for o in over], [(start, r["end"])])
            if start not in ELSEWHERE:
                self.assertEqual(over[0]["id"], mine[start]["id"])
                self.assertEqual(mine[start]["dependency"], "rust-core" if r["role"].endswith("_drop") else "rust-std")


if __name__ == "__main__":
    unittest.main()
