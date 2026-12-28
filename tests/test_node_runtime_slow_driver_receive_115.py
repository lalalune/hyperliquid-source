"""RE-012 #3927. Receive, wait and exception edges of the slow ABCI thread."""
import copy
import json
from pathlib import Path
import runpy
import unittest

P = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-i3927-slow-driver-receive"
V = runpy.run_path(str(P / "verify.py"))


class SlowDriver(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["U"].load_target()
        cls.builds = json.loads((P / "compiler.json").read_bytes())
        cls.native = cls.image.body(V["START"], 3935)
        cls.sites = cls.image.frame(V["START"])["sites"]

    def test_results(self):
        record = V["compare"](self.image, self.builds)
        self.assertEqual(json.loads((P / "records.json").read_bytes()), record)
        self.assertEqual(record["native"]["cases"], dict(
            closed=34, park=14, abort=32, block=96, invalid=6, preposted=3,
            arm_race=3, wait=18, unwind=28))
        self.assertEqual([record[k]["lsda_sites"] for k in ("native", "tuned")], [35, 35])
        self.assertEqual(record["native"]["handlers"]["wait"], "0xe9a")
        self.assertEqual(record["tuned"]["handlers"]["wait"], "0xed9")
        self.assertEqual(record["comparisons"]["tuned"]["size"], 3996)

    def test_mutated_wait_paths(self):
        imports = V["V"]["imports"](self.image)
        for va, offsets in ((V["START"], (0x717, 0x7dc)), (V["COND"], (0x200, 0x234, 0x292)),
                            (V["LOCK"], (0x288, 0x2a8, 0x38c, 0x3d2))):
            for off in offsets:
                raw = bytearray(self.image.body(va, self.image.fdes[va]["end"]-va))
                raw[off] ^= 1
                t = V["Trace"](self.image, {va: bytes(raw)})
                with self.subTest(va=hex(va), off=hex(off)), self.assertRaises(ValueError):
                    V["check_wait"](t, imports)
        with self.assertRaisesRegex(ValueError, "GLOB_DAT"):
            V["check_wait"](V["Trace"](self.image), {V["SYSCALL"]: "close"})

    def test_queue_and_notification(self):
        # Pop threshold, two decrements, fast notification, arm, backlog.
        for off in (0x51e, 0x5d8, 0x5ec, 0x6c2, 0x6f1, 0x881):
            raw = bytearray(self.native)
            raw[off] ^= 1
            with self.subTest(offset=hex(off)), self.assertRaises(ValueError):
                V["exercise"](V["Program"](bytes(raw)), self.sites)

    def test_compiled_calls(self):
        for off in (0x463, 0x49f, 0x4b0, 0x81b, 0xeeb, 0xf10):
            item = copy.deepcopy(self.builds["tuned"])
            field, = [f for f in item["fields"] if off < f["offset"] <= off+2]
            field["symbol"] = "other"
            with self.subTest(offset=hex(off)), self.assertRaises(ValueError):
                V["Program"](bytes.fromhex(item["body"]), item)

    def test_missing_guard_release_on_unwind(self):
        # Use the lock helper landing pad for a failing condvar wait.
        bad = [(s, n, 0xdb3 if pad == 0xe9a else pad, action) for s, n, pad, action in self.sites]
        with self.assertRaisesRegex(ValueError, "wait landing pad"):
            V["exercise"](V["Program"](self.native), bad)
