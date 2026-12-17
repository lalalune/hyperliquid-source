"""RE-012 #3911. No target execution or compiler needed for these controls."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3911-a-pool"
sys.path.insert(0, str(PACKET))
import verify_pool as proof


class PoolCleanup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.im = proof.image()
        packet = json.loads((PACKET / "records.json").read_text())
        cls.records = packet["records"]
        cls.raw = bytes.fromhex((PACKET / "rebuilt.hex").read_text())
        cls.rpc = packet["rpc"]

    def test_complete_unplaced_objects(self):
        for r in self.records:
            pc = r["start"]
            self.assertEqual(self.im.exact_fde(pc), (pc, r["end"]))
            target = self.im.read(pc, r["end"] - pc)
            self.assertEqual(target.hex(), r["target"])
            begin = r["source_offset"]
            src = self.raw[begin:begin+r["source_size"]]
            self.assertEqual(proof.sha(src), r["source_body_sha256"])
            if len(src) == len(target):
                self.assertEqual(proof.compare(src, target, r["relocations"]), r["comparison"])
                self.assertTrue(r["comparison"]["relocation_qualified"])
                self.assertEqual(len(r["bindings"]), len(r["relocations"]))
            else:
                self.assertIsNone(r["comparison"])
        pool = self.records[0]
        self.assertEqual(pool["comparison"]["equal_non_relocation_bytes"], 1242)
        self.assertEqual([b["operand"] for b in pool["bindings"] if b.get("raw_equal") is False],
                         [0x64c5c68])
        table, = [b for b in pool["bindings"] if b["operand"] == 0x6496578]
        for slot in table["slots"]:
            self.assertEqual(self.im.relative()[0x6496578+slot["offset"]], slot["target"])

    def test_every_stream_operand_and_instruction(self):
        r = self.records[2]
        self.assertEqual((r["start"], r["source_size"]), (proof.STREAM, 182))
        lsda = r["lsda"]
        self.assertEqual(self.im.read(lsda["address"], 32).hex(), lsda["raw"])
        code = bytes.fromhex(r["target"])
        masked = set()
        for field, binding, dest in zip(r["relocations"], r["bindings"],
                                        proof.EDGES[proof.STREAM], strict=True):
            off = field["offset"]
            rel = (off, field["kind"], field["addend"], (binding["symbol"],))
            self.assertEqual(proof.check_edge(self.im, proof.STREAM, code, rel, dest), binding)
            for i in range(off, off+4):
                masked.add(i)
                bad = bytearray(code)
                bad[i] ^= 1
                with self.assertRaisesRegex(ValueError, "redirected"):
                    proof.check_edge(self.im, proof.STREAM, bad, rel, dest)
            with self.assertRaises(ValueError):
                proof.check_edge(self.im, proof.STREAM, code, (*rel[:3], ("other",)), dest)
        self.assertEqual(len(masked), 36)
        src = self.raw[r["source_offset"]:r["source_offset"]+182]
        for i in set(range(182)) - masked:
            bad = bytearray(code)
            bad[i] ^= 1
            cmp = proof.compare(src, bytes(bad), r["relocations"])
            self.assertEqual(cmp["non_relocation_difference_offsets"], [i])

    def test_redirected_registration_slot(self):
        code = bytes.fromhex(self.records[2]["target"])
        field = (73, 9, -4, (proof.GOT[proof.RELEASE][0],))
        with patch.dict(self.im.relative(), {proof.RELEASE: 0x1570bf1}):
            with self.assertRaisesRegex(ValueError, "GOT"):
                proof.check_edge(self.im, proof.STREAM, code, field, proof.RELEASE)

    def test_rpc_call_limits_and_diagnostics(self):
        self.assertEqual(proof.caller(self.im), self.rpc)
        original = self.im.read
        for address in (0x2afa215, 0x2afa21a, 0x60613a, 0x2afa693, 0x2afa6a2, 0x6061c2, 0x2afab28):
            def corrupt(pc, n):
                data = bytearray(original(pc, n))
                if pc <= address < pc+n:
                    data[address-pc] ^= 1
                return bytes(data)
            with patch.object(self.im, "read", corrupt), self.assertRaises(ValueError):
                proof.caller(self.im)
