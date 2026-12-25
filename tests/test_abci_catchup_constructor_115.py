"""Check the #115 catch-up constructor, its sibling distinction and cleanup."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-catchup-constructor"
SHARD = ROOT / "research/byte-windows/abci-catchup-constructor.json"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
from elf_index import unwind_index
from fde_extents import eh_frame_records


def sha(data):
    return hashlib.sha256(data).hexdigest()


class AbciCatchupConstructor115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.census = json.loads((PACKET / "census.json").read_bytes())
        cls.rebuilt = (PACKET / "bodies.bin").read_bytes()
        sections, _ = unwind_index(cls.data)
        _, rows = eh_frame_records(cls.data, sections)
        text, = [s for s in sections if s["name"] == ".text"]
        cls.fdes = {r["start"]: r["end"] for r in rows}
        cls.delta = text["offset"] - text["address"]

    def body(self, start):
        return self.data[start + self.delta:self.fdes[start] + self.delta]

    def test_only_the_catchup_constructor_is_registered_here(self):
        self.assertEqual(sha(self.data), "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(self.census["target_sha256"], sha(self.data))
        live, = byte_progress.load_registry(ROOT, SHARD)["windows"]
        self.assertEqual((live["start"], live["end"], live["component"]), (0x2D275D0, 0x2D27712, "abci"))
        self.assertEqual(live["target_body_sha256"], sha(self.body(0x2D275D0)))
        window = live
        while window["source"]["body_sha256"] != sha(self.rebuilt[:322]) and "prior_candidate" in window:
            window = window["prior_candidate"]
        self.assertEqual(window["source"]["body_sha256"], sha(self.rebuilt[:322]))
        self.assertEqual(window["relocations"]["pointer"], ["records", 0, "relocations"])
        self.assertEqual(len(self.rebuilt), 438)

    def test_all_destinations_and_cleanup(self):
        expected = [
            (0x2D275D0, 280, [0x64E80E8, 0x64DF508, 0x2D25620, 0x64DF4A0, 0x64DF4A0, 0x64DF508,
                             0x2E04380, 0x64E76F8, 0x2E02D90, 0x63F0A50, 0x64DF4C0]),
            (0x2E04380, 88, [0x2E02D90, 0x64E76F8, 0x2DF7710, 0x64E76F8, 0x2DF7710, 0x63F0A50, 0x64DF4C0]),
        ]
        for (start, count, targets), row in zip(expected, self.census["records"], strict=True):
            target = self.body(start)
            self.assertEqual((row["start"], row["end"], row["target_body_sha256"]),
                             (start, self.fdes[start], sha(target)))
            source = self.rebuilt[row["source_offset"]:row["source_offset"]+len(target)]
            self.assertEqual(sha(source), row["source_body_sha256"])
            mask = row["relocations"]
            observed = byte_progress.compare(source, target, mask)
            self.assertEqual((observed["raw_equal_bytes"], observed["relocation_qualified"]), (count, True))
            bad = bytes([source[0] ^ 1]) + source[1:]
            self.assertFalse(byte_progress.compare(bad, target, mask)["relocation_qualified"])
            placed = bytearray(source)
            for dest, reloc, binding in zip(targets, mask, row["bindings"], strict=True):
                offset = reloc["offset"]
                self.assertEqual((binding["offset"], binding["destination"]), (offset, hex(dest)))
                self.assertEqual((reloc["addend"], reloc["width"]), (-4, 4))
                struct.pack_into("<i", placed, offset, dest-start-offset-4)
            self.assertEqual(placed, target)
            self.assertEqual(row["compiler_frame"]["lsda"], row["target_frame"]["lsda"])

    def test_an_equal_unplaced_sibling_has_another_step(self):
        fields = self.census["records"][0]["relocations"]
        for start, step in [(0x2D275D0, 0x2D25620), (0x5A08F80, 0x5A07EC0)]:
            target = self.body(start)
            self.assertTrue(byte_progress.compare(self.rebuilt[:322], target, fields)["relocation_qualified"])
            self.assertEqual(start + 164 + struct.unpack_from("<i", target, 160)[0], step)
            wrong = bytearray(target)
            wrong[160] ^= 1
            self.assertTrue(byte_progress.compare(self.rebuilt[:322], wrong, fields)["relocation_qualified"])
            self.assertNotEqual(start + 164 + struct.unpack_from("<i", wrong, 160)[0], step)
