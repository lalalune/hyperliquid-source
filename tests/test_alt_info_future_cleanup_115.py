"""Static #115 ABCI future constructor placement and controls."""
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
M = runpy.run_path(str(ROOT / "research/work-items/RE-015-alt-info-future-cleanup/replay.py"))


class InfoFutureCleanup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = M["replay"]()

    def test_complete_predictions(self):
        self.assertEqual(self.report["stats"], dict(windows=12, bytes=1754, gain=36, calls=48, drops=10))
        rows = {r["start"]: r for r in self.report["records"]}
        self.assertEqual(len(rows[0x297c880]["witnesses"]), 17)
        self.assertEqual(rows[0x297c880]["destination"], 0x29ef5f0)
        # One identical unplaced Rust body, two distinct cleanup targets.
        first, second = rows[0x29683d0], rows[0x297cbc0]
        self.assertEqual(first["symbol"], second["symbol"])
        self.assertEqual([x["destination"] for x in (first, second)], [0x29edd80, 0x29e1040])

    def test_unanimity_and_size(self):
        row = next(r for r in self.report["records"] if r["start"] == 0x297c880)
        group = row["witnesses"]
        with self.assertRaisesRegex(ValueError, "conflicting"):
            M["predict"]([*group[:-1], dict(group[-1], drop=0x29ecf10)], b"")
        with self.assertRaisesRegex(ValueError, "absent"):
            M["predict"]([], b"")
        with self.assertRaisesRegex(ValueError, "allocation size"):
            M["predict"]([dict(group[0], size=48)], b"\xc3")

    def test_dispatcher_store_controls(self):
        elf = M["ELF"]
        target = elf["Target"]((ROOT / elf["TARGET_REL"]).read_bytes())
        starts = {r["start"] for r in self.report["records"]}
        data = bytearray(target.data)
        section = target.section(".text")
        # Corrupt the destination of the observed vtable store at 0x29758c0.
        data[section["offset"] + 0x29758c3 - section["addr"]] ^= 8
        target.data = data
        with self.assertRaisesRegex(ValueError, "pair stores"):
            M["witnesses"](target, starts)
