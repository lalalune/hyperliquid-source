"""RE-009 #3923: nested Rayon rows, static #115 replay and corruptions."""
import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-abci-nested-collect"
spec = importlib.util.spec_from_file_location("nested_collect", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class NestedCollectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = v.job.Target()
        cls.report = json.loads((PACKET / "comparison.json").read_bytes())
        cls.src = bytes.fromhex(cls.report["compiler_hex"])
        cls.old = {r["callee"]: r for r in json.loads(v.GROUP.read_bytes())["trials"]}

    def test_historical_and_recompiled_handoffs(self):
        self.assertEqual(v.sha(self.t.data), self.report["target_sha256"])
        self.assertEqual(v.sha(self.t.data), v.TARGET)
        for route, record in zip(v.ROUTES, self.report["comparisons"], strict=True):
            start, driver = route[3:5]
            body = self.t.body(start)
            old = self.old[start]
            self.assertEqual((len(self.src), len(body)), (445, 446))
            self.assertFalse(record["byte_match"])
            self.assertEqual(v.sha(body), old["target_sha256"])
            self.assertEqual(v.sha(body), record["sha256"])
            self.assertEqual(self.t.fdes[start], record["fde"])
            fields = [r["offset"] for r in old["relocations"]]
            for source in (self.src, bytes.fromhex(old["source_hex"])):
                jumps = v.compare_text(self.t, source, body, fields)
                self.assertEqual([list(j) for j in jumps], record["jumps"])
            edges = v.destinations(self.t, start, body, driver)
            self.assertEqual({p: hex(dest) for p, (_, dest) in edges.items()},
                             {r["offset"] + 1: r["target"] for r in record["bindings"]})
            stack = v.handoff(self.t, body[0x4f:0xc8])
            self.assertEqual([stack[p] for p in (0x18, 0x30, 0x38, 0x80)],
                             ["actions_len", "request", "min_u64", "rows_len"])

    def test_wrong_length_or_destination(self):
        mutations = [
            (0x78, 0x43, 0x42, "wrong unsigned minimum"),  # cmovae -> cmovb
            (0x78, 0x43, 0x4d, "cmovge"),                # signed instead of unsigned
            (0x83, 0x68, 0x60, "stack words"),           # wrong context slot
            (0x87, 0x10, 0x20, "stack words"),           # vector length replaced
            (0xdd, 0x75, 0x74, "local jump mismatch"),   # inverted commit
            (0xe5, 0x10, 0x08, "unexpected text"),       # length written into pointer
            (0xfc, 0x90, 0x80, "unexpected text"),       # reserve for a smaller row
        ]
        for _, _, _, start, *_ in v.ROUTES:
            offsets = [f["offset"] for f in self.old[start]["relocations"]]
            for pos, value, other, error in mutations:
                with self.subTest(start=hex(start), offset=hex(pos)):
                    bad = bytearray(self.t.body(start))
                    self.assertEqual(bad[pos], value)
                    bad[pos] = other
                    with self.assertRaisesRegex(ValueError, error):
                        v.compare_text(self.t, self.src, bytes(bad), offsets)

    def test_producer_reads_owned_length_and_callback_limit(self):
        for _, _, _, _, driver, run, *_ in v.ROUTES:
            first = self.t.body(driver)
            second = self.t.body(run)
            v.producer_reads(self.t, first, second)
            # Read the request instead of the computed minimum.
            self.assertEqual(second[0x2d], 0x28)
            bad = second[:0x2d] + bytes([0x20]) + second[0x2e:]
            with self.assertRaisesRegex(ValueError, "callback limit"):
                v.producer_reads(self.t, first, bad)

    def test_wrong_external_destinations(self):
        for route, peer in zip(v.ROUTES, reversed(v.ROUTES)):
            start, driver = route[3:5]
            wrong = bytearray(self.t.body(start))
            struct.pack_into("<i", wrong, 0xc9, peer[4] - (start + 0xcd))
            with self.assertRaisesRegex(ValueError, "external destinations"):
                v.destinations(self.t, start, bytes(wrong), driver)
            for rel in self.old[start]["relocations"]:
                changed = bytearray(self.t.body(start))
                changed[rel["offset"] + 1] ^= 1
                with self.assertRaisesRegex(ValueError, "external destinations"):
                    v.destinations(self.t, start, bytes(changed), driver)


if __name__ == "__main__":
    unittest.main()
