"""Offline selector placement controls for #115."""
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
M = runpy.run_path(str(ROOT / "research/work-items/RE-008-alt-selector-tables/replay.py"))


class SelectorTables(unittest.TestCase):
    def test_exact_fdes_and_copy_order(self):
        report = M["replay"](False)
        self.assertEqual(report["stats"], dict(bytes=16031, gain=1206, fields=312,
                                                components=dict(staking=63, consensus=8, evm=6)))
        fields = {r["start"]: r["fields"] for r in report["records"]}
        self.assertEqual(len(fields), 77)
        self.assertEqual(fields[0x22dc290][-2]["keys"],
                         ["Legacy", "Eip2930", "Eip1559", "Eip4844", "Eip7702"])
        self.assertEqual(fields[0x2692a20][-2]["choices"], [0x64373c8])
        # Two distinct CDepositAction slices share the final MessagePack error path.
        for start, addr in [(0x5354570, 0x64a6cd8), (0x58d7a10, 0x64b5d20)]:
            self.assertEqual(fields[start][-2]["destination"], addr)
            self.assertEqual(fields[start][-1]["destination"], 0x47d2c90)

    def test_table_requires_order_and_exact_length(self):
        v = M["V"]
        target = v["Target"]((ROOT / v["TARGET_REL"]).read_bytes())
        keys = (b"Ok", b"OutOfGas", b"Error", b"UnexpectedError")
        swapped = keys[:1] + (keys[2], keys[1]) + keys[3:]
        short = keys[:-1] + (b"UnexpectedErro",)
        self.assertEqual(M["tables"](target, [keys, swapped, short]),
                         {keys: [0x64373c8], swapped: [], short: []})
