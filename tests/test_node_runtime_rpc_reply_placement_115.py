"""RE-012 #3927. Full synchronous reply including register scheduling and LSDA."""
import copy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-012-i3927-rpc-reply-placement"
CHECK = runpy.run_path(str(P / "verify.py"))
V, ENTRY = CHECK["V"], CHECK["ENTRY"]


class ReplyPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packet = json.loads((P / "records.json").read_bytes())
        cls.image = CHECK["X"].load_image()
        start, end = cls.image.exact_fde(ENTRY)
        cls.target = bytes(CHECK["X"].Machine(cls.image).read_code(start, end-start))
        cls.early = cls.packet["early"]
        cls.final = cls.packet["compiler_result"]

    def test_two_negative_results_and_complete_placement(self):
        self.assertEqual(self.packet["target_sha256"], CHECK["X"].SHA256)
        for path, expected in self.packet["sources"].items():
            self.assertEqual(sha256((ROOT / path).read_bytes()).hexdigest(), expected)
        plain = self.packet["plain"]
        self.assertEqual(len(bytes.fromhex(plain["compiler"]["body"])), 1738)
        self.assertNotEqual(*plain["frames"])
        CHECK["permutation"](self.early, self.final)
        _, first = CHECK["bind"](self.early, self.target)
        self.assertEqual(first["remaining"], self.packet["early_remaining"])
        self.assertEqual(len(first["remaining"]), 21)
        body, row = CHECK["bind"](self.final, self.target)
        self.assertEqual([row], self.packet["records"])
        self.assertEqual((len(body), row["fixed_equal"], len(row["raw_differences"])), (1729, 1653, 64))
        self.assertEqual(body, self.target)
        self.assertEqual(body, (P / "placed.bin").read_bytes())
        self.assertEqual(CHECK["window"](row), json.loads(CHECK["SHARD"].read_bytes()))

    def test_both_schedules_with_independent_addresses(self):
        for rec in (self.early, self.final):
            code = bytearray.fromhex(rec["compiler"]["body"])
            for pos, _, dest in rec["model_fields"]:
                struct.pack_into("<i", code, pos, dest - V["MODEL"] - pos - 4)
            replay, traces = V["replay"](self.image, self.target, bytes(code), rec["frames"])
            self.assertEqual(replay, self.packet["replay"])
            self.assertEqual(sha256(traces).hexdigest(), self.packet["traces_sha256"])
            self.assertEqual(traces, (CHECK["PRIOR"] / "cases.jsonl").read_bytes())
            self.assertEqual((replay["normal"]["cases"], len(replay["faults"])), (928, 30))

    def test_reject_changed_placement_and_unwind(self):
        for index in range(19):
            bad = copy.deepcopy(self.final)
            bad["compiler"]["fields"][index]["addend"] += 1
            with self.assertRaisesRegex(ValueError, "compiler displacement"):
                CHECK["bind"](bad, self.target)
        bad = copy.deepcopy(self.final)
        bad["model_fields"][0], bad["model_fields"][1] = bad["model_fields"][1], bad["model_fields"][0]
        with self.assertRaisesRegex(ValueError, "ordered destinations"):
            CHECK["bind"](bad, self.target)
        bad = copy.deepcopy(self.final)
        bad["frames"][1]["sites"][1][2] += 1
        with self.assertRaisesRegex(ValueError, "unwind"):
            CHECK["bind"](bad, self.target)

    def test_no_changes_beyond_independent_moves(self):
        for pos in (0x67, 0x6c, 0x59c, 0x660, 0x668):
            bad = copy.deepcopy(self.final)
            body = bytearray.fromhex(bad["compiler"]["body"])
            body[pos] ^= 1
            bad["compiler"]["body"] = body.hex()
            with self.assertRaisesRegex(ValueError, "unexpected instruction change"):
                CHECK["permutation"](self.early, bad)
        for stage in ("lower", "schedule"):
            with self.assertRaisesRegex(ValueError, "unexpected compiler input"):
                CHECK["C"][stage]("")
