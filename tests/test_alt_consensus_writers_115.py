"""Static #3926 writer placements, specialization and corruption controls."""
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
M = runpy.run_path(str(ROOT / "research/work-items/RE-008-alt-consensus-writers/replay.py"))


class ConsensusWriters(unittest.TestCase):
    def test_complete_replay(self):
        report = M["replay"]()
        self.assertEqual(report["stats"], dict(windows=23, bytes=11146, gain=374, fields=106))
        by_start = {row["start"]: row["fields"] for row in report["records"]}
        self.assertEqual(len(by_start), 23)
        self.assertEqual([f["destination"] for f in by_start[0x542c7d0]], [0x5822b90, 0x5967f70])
        self.assertEqual([f["destination"] for f in by_start[0x542cb90]], [0x5822850, 0x59680a0])

    def test_missing_and_conflicting_peers(self):
        for choices in ([], [0x5822850], [0x5822850, 0x5822b90]):
            with self.assertRaisesRegex(ValueError, "peers"):
                M["unanimous"](choices)

    def test_wrong_location(self):
        elf = M["ELF"]
        t = elf["Target"]((ROOT / elf["TARGET_REL"]).read_bytes())
        with self.assertRaisesRegex(ValueError, "panic location"):
            M["panic_pair"](t, [(0x51382d0, 525), (0x5140ab0, 527)], b"navigate.rs", 161, 36)

    def test_wrong_addend_and_nonzero_slot(self):
        field = dict(offset=1, type=4, addend=-4, width=4)
        args = ([dict(role="reserve")], dict(reserve=0x5963a10))
        with self.assertRaisesRegex(ValueError, "relocation"):
            M["link"](0, bytes(5), [dict(field, addend=-3)], *args)
        with self.assertRaisesRegex(ValueError, "compiler slot"):
            M["link"](0, bytes(4)+b"\x01", [field], *args)
