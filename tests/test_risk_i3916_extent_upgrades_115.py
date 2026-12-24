"""#3916: former risk extent mismatches now compared over the whole #115 extent."""
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402

ELF = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Packet, compiler relocation count.
PACKETS = {"RE-007-risk-spot-pools": 39, "RE-007-risk-spot-debit": 35,
           "RE-007-risk-spot-keyed-debit": 38}


class ExtentUpgrades(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.elf = ELF.read_bytes()
        cls.windows = {w["start"]: w for w in bp.load_registry(ROOT)["windows"] if w["target"] == "node115"}
        text, = [s for s in bp.sections(cls.elf) if s["name"] == ".text"]
        cls.delta = text["offset"] - text["address"]

    def rows(self):
        for name, count in PACKETS.items():
            packet = ROOT / "research/work-items" / name
            blob = (packet / "bodies.bin").read_bytes()
            for r in json.loads((packet / "records.json").read_text())["records"]:
                source = blob[r["source_offset"]:][:r["size"]]
                target = self.elf[r["start"] + self.delta:r["end"] + self.delta]
                with self.subTest(name, start=hex(r["start"])):
                    yield r, source, target, count

    def test_target(self):
        self.assertEqual(bp.digest(self.elf), SHA)

    def test_whole_extent(self):
        for r, source, target, count in self.rows():
            self.assertEqual(bp.digest(source), r["source_body_sha256"])
            self.assertEqual(bp.digest(target), r["target_body_sha256"])
            self.assertEqual(len(r["relocations"]), count)
            self.assertTrue(bp.compare(source, target, r["relocations"])["relocation_qualified"])
            for f in r["relocations"]:
                at = f["offset"]
                value, = struct.unpack("<i", target[at:at + 4])
                self.assertEqual(r["start"] + at + 4 + value, f["target"])

    def test_registered_without_mismatch(self):
        for r, *_ in self.rows():
            w = self.windows[r["start"]]
            self.assertNotIn("comparison_mode", w)
            self.assertEqual((w["component"], w["end"]), ("risk", r["end"]))

    def test_every_code_byte_is_compared(self):
        for r, source, target, _ in self.rows():
            masked = {f["offset"] + i for f in r["relocations"] for i in range(4)}
            for at in set(range(len(target))) - masked:
                bad = bytearray(target)
                bad[at] ^= 1 << at % 8
                self.assertFalse(bp.compare(source, bytes(bad), r["relocations"])["relocation_qualified"])
            with self.assertRaises(ValueError):
                bp.compare(source, target[:-1], r["relocations"])


if __name__ == "__main__":
    unittest.main()
