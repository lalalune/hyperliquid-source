import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research/work-items/RE-009-node115-abci-state-decode-thread"
sys.path.insert(0, str(REPO / "research/work-items/RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(REPO / "tools"))
import byte_progress
from dispatch import Target

PREFIX = "node115-fp-abci-state-decode-thread-"
DECODE = 0x4D99190
# vtable: spawn, closure drop, entry point, closure size
VTABLES = {0x64512A0: (0x2D46F90, 0x2DF6070, 0x2DD68B0, 0x40), 0x64AA768: (0x5613A70, 0x562F740, 0x561FCC0, 0x40),
           0x64AA7A8: (0x5614960, 0x562ABD0, 0x561FED0, 0x50), 0x6400530: (0x15B80E0, 0x15BB300, 0x15B8FD0, 0x58),
           0x64512C0: (0x2D47710, 0x2DF41C0, 0x2DD5F80, 0x30)}
# They share a source body with a registered window but reach other callees.
RETIRED = {0x5613A70, 0x561FCC0}


def sha(data):
    return hashlib.sha256(data).hexdigest()


class AbciStateDecodeThread115(unittest.TestCase):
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
        self.assertEqual((len(self.records), sum(r["end"] - r["start"] for r in self.data["records"])), (16, 12988))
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
                value = int.from_bytes(native[at:at + 4], "little", signed=True)
                if f["kind"] == 23:
                    self.assertEqual((value, value - reloc["addend"]), (f["thread_offset"], -1120))
                    continue
                va = start + at - reloc["addend"] + value
                self.assertEqual(hex(va), f["effective_va"])
                if "destination" in f:
                    self.assertEqual(hex(self.target.relative[va]), f["destination"])

    def test_decoder_constants(self):
        body = self.source(self.records[DECODE])
        self.assertIn(bytes.fromhex("66c74424222000"), body)  # nesting limit 32 at +0x22 of the decoder
        self.assertIn(b"\xb0\x38", body)  # NodeError::AbciStateDeserialize
        self.assertIn(b"\xb0\x44", body)  # Ok, the first value after the 22 NodeError variants
        for main in (0x2DD68B0, 0x561FCC0):
            self.assertIn(hex(DECODE), [f.get("destination") for f in self.records[main]["links"]])

    def test_vtables_tie_each_spawn_to_its_thread(self):
        for table, (spawn, drop, main, size) in VTABLES.items():
            links = [f for f in self.records[spawn]["links"] if "vtable" in f]
            self.assertEqual([(f["effective_va"], f["vtable"]) for f in links], [(hex(table), [hex(drop), hex(main)])])
            self.assertEqual((self.target.relative[table], self.target.relative[table + 24]), (drop, main))
            self.assertEqual(struct.unpack("<QQ", self.target.read(table + 8, 16)), (size, 8))

    def test_controls_are_rejected(self):
        self.assertEqual([c["control"] for c in self.data["controls"]],
                         ["another error variant", "default nesting limit", "input not returned", "result in a struct", "thread that returns"])

    def test_windows_are_disjoint_and_only_the_decoder_is_first_party(self):
        mine = {w["start"]: w for w in self.windows if w["id"].startswith(PREFIX)}
        self.assertEqual(set(mine), set(self.records) - RETIRED)
        for start, r in self.records.items():
            if start in RETIRED:
                continue
            over = [o for o in self.windows if o["target"] == "node115" and o["start"] < r["end"] and o["end"] > start]
            self.assertEqual([(o["id"], o["end"]) for o in over], [(mine[start]["id"], r["end"])])
            tag = None if start == DECODE else "rust-core" if r["role"].endswith(("_drop", "_call")) else "rust-std"
            self.assertEqual(mine[start].get("dependency"), tag)


if __name__ == "__main__":
    unittest.main()
