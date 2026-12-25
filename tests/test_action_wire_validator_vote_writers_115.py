"""Independent checks of the #115 ValidatorL1VoteAction packet using only the stdlib."""
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-validator-vote-writers"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from elf_index import sections


class ValidatorVoteWriters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.packet = json.loads((PACKET / "records.json").read_bytes())
        cls.writer, = cls.packet["records"]
        cls.secs = {r["name"]: r for r in sections(cls.node)}

    def read(self, addr, n, name=".text"):
        sec = self.secs[name]
        offset = addr - sec["address"]
        self.assertTrue(0 <= offset <= sec["size"] - n)
        offset += sec["offset"]
        return self.node[offset:offset+n]

    def test_compiler_extent_and_target_operands(self):
        self.assertEqual(sha256(self.node).hexdigest(), self.packet["target_sha256"])
        w = self.writer
        va = 0x50D0CC0
        self.assertEqual(w["start"], va)
        raw = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), w["source_body_sha256"])
        target = self.read(va, 5085)
        rows = w["relocations"]
        result = compare(raw, target, rows)
        self.assertEqual(result, w["comparison"])
        self.assertTrue(result["relocation_qualified"])
        self.assertEqual(result["non_relocation_bytes"], 4617)
        corrupted = bytearray(raw)
        corrupted[0] ^= 1
        self.assertFalse(compare(corrupted, target, rows)["relocation_qualified"])
        t = self.packet["targets"][hex(va)]
        expect = {row["offset"]: int(row["dest"], 16) for row in t["data"] + t["calls"]}
        actual = {i: va+i+4+unpack_from("<i", target, i)[0] for i in (r["offset"] for r in rows)}
        self.assertEqual(actual, expect)
        self.assertEqual(len(actual), 117)
        # The final four bytes are an address operand. A relink passes the
        # fixed-byte comparison, so the destination has to be checked as well.
        changed = bytearray(target)
        changed[-1] ^= 1
        self.assertTrue(compare(raw, changed, rows)["relocation_qualified"])
        last = len(changed) - 4
        self.assertNotEqual(va+len(changed)+unpack_from("<i", changed, last)[0], expect[last])

    def test_seven_dispatches_and_jump_tables(self):
        writers = self.packet["targets"]
        self.assertEqual(len(writers), 7)
        for key, t in writers.items():
            va, pc = int(key, 16), int(t["caller"]["site"], 16)
            call = self.read(pc, 5)
            self.assertEqual(call[0], 0xe8)
            self.assertEqual(pc+5+unpack_from("<i", call, 1)[0], va)
            table = t["data"][0]
            base = int(table["dest"], 16)
            offsets = unpack_from("<7i", self.read(base, 28, ".rodata"))
            self.assertEqual(dict(zip("DQCPGOE", [base+x-va for x in offsets])), table["table"])
            for datum in t["data"][1:]:
                if "literal" in datum:
                    literal = datum["literal"].encode()
                    self.assertEqual(self.read(int(datum["dest"], 16), len(literal), ".rodata"), literal)

    def test_helper_claims_stay_bounded(self):
        helpers = self.writer["helpers"]
        self.assertEqual(len(helpers), 24)
        gaps = {int(k, 16) for k, v in helpers.items() if v["status"] == "rust-extent"}
        self.assertEqual(gaps, {0x530DCA0, 0x5308F90, 0x5305840, 0x5963A10})
        checked = 0
        for address, v in helpers.items():
            if v["status"] == "fixed-and-frame":
                target = self.read(int(address, 16), v["target_size"])
                result = compare(bytes.fromhex(v["body"]), target, v["relocations"])
                self.assertEqual(result, v["comparison"])
                self.assertTrue(result["relocation_qualified"])
                self.assertEqual(v["frame_gaps"], [])
                checked += 1
        self.assertEqual(checked, 17)
