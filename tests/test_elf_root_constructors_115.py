import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-elf-root-constructors"
spec = importlib.util.spec_from_file_location("constructors", PACKET / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)


class ConstructorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof = json.loads((PACKET / "records.json").read_bytes())
        cls.image = (PACKET / "linked.bin").read_bytes()

    def test_population(self):
        self.assertEqual(model.replay(self.proof["objects"]), (self.proof, self.image))
        rows = self.proof["records"]
        self.assertEqual(len(rows), 383)
        self.assertEqual(len(self.image), 32358)
        self.assertEqual(len(self.proof["excluded"]), 10)
        descs = [d for r in rows for d in r["descriptors"]]
        self.assertEqual(len({d[0] for d in descs}), 1080)
        self.assertEqual(sum(bool(d[1]) for d in descs), 642)
        self.assertEqual(self.proof["got"], [0x64df480, 0x64df498])

    def test_reject_shifted_calls_or_wrong_niche(self):
        for row in self.proof["records"]:
            obj = self.proof["objects"][row["count"]-1]
            start = row["start"]
            pos = row["offset"]
            target = self.image[pos:pos+row["end"]-start]
            for i in range(2):
                wrong = self.proof["got"].copy()
                wrong[i] += 8
                self.assertNotEqual(model.link(obj, start, wrong), target)
            mutant = copy.deepcopy(obj)
            source = bytearray.fromhex(obj["body"])
            tag = source.index(struct.pack("<Q", 2**63 + 1))
            source[tag] ^= 1
            mutant["body"] = source.hex()
            self.assertNotEqual(model.link(mutant, start, self.proof["got"]), target)
            mutant["fields"][0][0] += 1
            with self.assertRaisesRegex(ValueError, "allocator relocations"):
                model.link(mutant, start, self.proof["got"])

    def test_descriptor_bounds_and_relocations(self):
        buf = struct.pack("<5Q", 0, 32, 8, 0, 0)
        rel = {0: 10, 24: 20, 32: 30}
        valid = {10, 20, 30}
        self.assertEqual(model.descriptor(buf, 0, 0, rel, set(rel), valid), [0, 10, 32, 8, 20])
        for data, moved, starts in [(buf[:-1], set(rel), valid), (buf, set(rel) | {8}, valid),
                                    (struct.pack("<5Q", 0, 32, 3, 0, 0), set(rel), valid),
                                    (buf, set(rel), {10, 30}), (buf, set(rel), {20, 30})]:
            with self.assertRaises(ValueError):
                model.descriptor(data, 0, 0, rel, moved, starts)
