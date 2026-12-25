"""#3916: the evaluator 0x366e7a0 is compared over its whole #115 extent."""
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402

PACKET = ROOT / "research/work-items/RE-007-risk-deviation-exact-115"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x366E7A0, 0x366EBD1


class DeviationExtent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        elf = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        assert bp.digest(elf) == SHA
        text, = [s for s in bp.sections(elf) if s["name"] == ".text"]
        delta = text["offset"] - text["address"]
        cls.target = elf[START + delta:END + delta]
        cls.source = (PACKET / "evaluate.bin").read_bytes()
        cls.row, = json.loads((PACKET / "records.json").read_text())["records"]
        cls.rel = cls.row["relocations"]

    def test_whole_extent(self):
        self.assertEqual((self.row["start"], self.row["end"]), (START, END))
        self.assertEqual(bp.digest(self.source), self.row["source_body_sha256"])
        self.assertEqual(bp.digest(self.target), self.row["target_body_sha256"])
        self.assertEqual(len(self.rel), 14)
        self.assertTrue(bp.compare(self.source, self.target, self.rel)["relocation_qualified"])

    def test_destinations(self):
        want = {c["offset"]: c["slot"] or c["start"] for c in self.row["calls"]}
        want |= {c["offset"]: c["address"] for c in self.row["constants"]}
        got = {r["offset"]: START + r["offset"] + 4 + struct.unpack_from("<i", self.target, r["offset"])[0]
               for r in self.rel}
        self.assertEqual(got, want)

    def test_registered_without_mismatch(self):
        w, = [w for w in bp.load_registry(ROOT)["windows"] if w["target"] == "node115" and w["start"] == START]
        self.assertNotIn("comparison_mode", w)
        self.assertEqual((w["component"], w["end"]), ("risk", END))

    def test_controls(self):
        masked = {r["offset"] + i for r in self.rel for i in range(4)}
        for at in set(range(len(self.target))) - masked:
            bad = bytearray(self.target)
            bad[at] ^= 1 << at % 8
            self.assertFalse(bp.compare(self.source, bytes(bad), self.rel)["relocation_qualified"])
        with self.assertRaises(ValueError):
            bp.compare(self.source, self.target[:-1], self.rel)


if __name__ == "__main__":
    unittest.main()
