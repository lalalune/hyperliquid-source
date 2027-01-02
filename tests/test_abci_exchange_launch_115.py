"""RE-009. Independent offline checks for the two Exchange root capture launchers."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-exchange-launch"
SHARD = ROOT / "research/byte-windows/abci-exchange-launch.json"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from elf_index import sections

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LOW, HIGH = 0x2b7f5b0, 0x54423c0
LENGTHS = {LOW: 4668, HIGH: 4612}
LINKS = {LOW: [(4, 0x5bbd780), (9, 0x64e4e70), (4, 0x29f9300)], HIGH: [(4, 0x57c3b30)]}


class ExchangeLauncher(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        cls.records = doc["records"]
        cls.raw = (PACKET / "bodies.bin").read_bytes()
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        if doc["target_sha256"] != SHA or hashlib.sha256(node).hexdigest() != SHA:
            raise ValueError("node #115")
        secs = {s["name"]: s for s in sections(node)}
        text = secs[".text"]
        base = text["offset"] - text["address"]
        cls.target = {va: node[base+va:base+va+n] for va, n in LENGTHS.items()}
        s = secs[".rela.dyn"]
        cls.slots = {va: target for va, info, target in struct.iter_unpack(
            "<QQq", node[s["offset"]:s["offset"] + s["size"]])
            if info == 8 and (0x64a8160 <= va < 0x64a8868 or
                              0x644b2d0 <= va < 0x644b9d8 or va == 0x64e4e70)}

    def test_whole_fdes(self):
        windows = json.loads(SHARD.read_text(encoding='utf-8'))["windows"]
        self.assertEqual([r["start"] for r in self.records], [LOW, HIGH])
        self.assertEqual(len(self.raw), 9280)
        cursor = 0
        for i, (record, win) in enumerate(zip(self.records, windows, strict=True)):
            va = record["start"]
            size = LENGTHS[va]
            self.assertEqual((record["end"], record["source_offset"]), (va+size, cursor))
            self.assertEqual((win["start"], win["end"]), (va, va+size))
            orig = win
            while orig.get("relocations") is None and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig["relocations"]["pointer"], ["records", i, "relocations"])
            self.assertEqual((orig["source"]["offset"], orig["source"]["length"]), (cursor, size))
            source = self.raw[cursor:cursor+size]
            cursor += size
            self.assertEqual(orig["source"]["body_sha256"], hashlib.sha256(source).hexdigest())
            self.assertEqual(win["target_body_sha256"], hashlib.sha256(self.target[va]).hexdigest())
            actual = compare(source, self.target[va], record["relocations"])
            self.assertEqual(actual, record["comparison"])
            self.assertEqual(actual["equal_non_relocation_bytes"], 4476 if va == LOW else 4428)
            self.assertEqual(actual["non_relocation_difference_offsets"], [])
            for k in ["cie", "cfa", "range", "lsda", "personality"]:
                self.assertEqual(record["object_unwind"][k], record["target_unwind"][k])
                self.assertEqual(record["linked_unwind"][k], record["target_unwind"][k])

    def test_table_ordinals_and_roles(self):
        for record in self.records:
            rows = record["tables"]
            self.assertEqual(len(rows), 45)
            slots = {}
            for i, (row, methods) in enumerate(zip(rows, record["source_methods"], strict=True)):
                self.assertEqual(i+1, row["tag"])
                self.assertEqual([m["tag"] for m in methods], [i+1]*len(methods))
                self.assertEqual([m["slot"] for m in methods], [m["slot"] for m in row["methods"]])
                for ordinal in row["ordinals"]:
                    self.assertNotIn(ordinal, slots)
                    slots[ordinal] = row
                base = int(row["destination"], 16)
                actual = {k: self.slots[base+k] for k in range(40) if base+k in self.slots}
                self.assertEqual(actual, {m["slot"]: int(m["destination"], 16)
                                          for m in row["methods"]})
            self.assertEqual(sorted(slots), list(range(59)))
            self.assertNotEqual(slots[17]["destination"], slots[24]["destination"])
            self.assertEqual(slots[17]["methods"], slots[24]["methods"])
            self.assertIs(slots[24], slots[55])
            self.assertEqual([slots[i]["methods"][-2]["destination"] for i in (8, 10, 58)],
                             ["0x44e7090", "0x3d26c30", "0x3d25f00"])

    def test_every_link_and_wrong_destination(self):
        self.assertEqual(self.slots[0x64e4e70], 0x5bbc210)
        for record in self.records:
            va = record["start"]
            source = self.raw[record["source_offset"]:record["source_offset"] + LENGTHS[va]]
            target = self.target[va]
            relocs = record["relocations"]
            goals = [(2, int(row["destination"], 16)) for row in record["tables"]] + LINKS[va]
            for r, (kind, addr) in zip(relocs, goals, strict=True):
                offset = r["offset"]
                self.assertEqual((r["kind"], r["width"], r["addend"]), (kind, 4, -4))
                self.assertEqual(source[offset:offset+4], bytes(4))
                pc = va + offset + 4
                self.assertEqual(pc + struct.unpack_from("<i", target, offset)[0], addr)
                changed = bytearray(target)
                changed[offset] ^= 1
                self.assertTrue(compare(source, changed, relocs)["relocation_qualified"])
                self.assertNotEqual(pc + struct.unpack_from("<i", changed, offset)[0], addr)
            changed = bytearray(source)
            changed[0] ^= 1
            self.assertFalse(compare(changed, target, relocs)["relocation_qualified"])
