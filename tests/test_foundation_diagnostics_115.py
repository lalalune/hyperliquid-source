"""RE-001 #3906. Check the archived Rust inputs and the linked Foundation users."""
import hashlib
import json
from pathlib import Path
import struct
import unittest

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3906-foundation-diagnostics"


class FoundationDiagnostics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc = json.loads((PACKET / "records.json").read_bytes())
        cls.rows = {int(r["address"], 16): r for r in doc["records"]}
        cls.src = (PACKET / "probe.bin").read_bytes()
        with (ROOT / "artifacts/node/115/hl-node").open("rb") as node:
            digest = hashlib.file_digest(node, "sha256").hexdigest()
            if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
                raise ValueError("node #115 required")
            node.seek(0)
            elf = ELFFile(node)
            ro = elf.get_section_by_name(".rodata")
            cls.base = ro["sh_addr"]
            cls.data = ro.data()
            text = elf.get_section_by_name(".text")
            cls.start = text["sh_addr"]
            cls.code = text.data()

    def test_registered_payloads(self):
        shard = json.loads((ROOT / "research/data-windows/foundation-diagnostics.json").read_bytes())
        windows = shard["data_windows"]
        self.assertEqual(len(self.rows), 218)
        self.assertEqual(len(self.src), 4274)
        offset = 0
        for va, row in self.rows.items():
            n = row["size"]
            self.assertEqual(offset, row["offset"])
            pos = va - self.base
            payload = self.src[offset:offset+n]
            self.assertEqual(payload, self.data[pos:pos+n])
            self.assertNotEqual(payload, self.data[pos+1:pos+n+1])
            self.assertEqual(hashlib.sha256(payload).hexdigest(), row["sha256"])
            offset += n
        self.assertEqual(offset, len(self.src))
        self.assertEqual(len(windows), len({w["address"] for w in windows}))
        covered = set()
        for line in (PACKET / "existing.tsv").read_text().splitlines()[1:]:
            probe, start, length, name = line.split("\t")
            address = int(probe, 16)
            self.assertLess(address, int(start, 16)+int(length))
            self.assertLess(int(start, 16), address+self.rows[address]["size"])
            self.assertTrue(name)
            covered.add(address)
        self.assertEqual(len(windows), 125)
        self.assertEqual({w["address"] for w in windows}, set(self.rows)-covered)
        for w in windows:
            r = self.rows[w["address"]]
            self.assertEqual(w["target_body_sha256"], r["sha256"])
            self.assertEqual(w["size"], r["size"])
            self.assertEqual(w["source"]["offset"], r["offset"])

    def test_rip_targets(self):
        instructions = set()
        for va, row in self.rows.items():
            for _, site, raw in row["lea"]:
                address = int(site, 16)
                self.assertNotIn(address, instructions)
                instructions.add(address)
                pos = address - self.start
                op = self.code[pos:pos + 7]
                self.assertEqual(op.hex(), raw)
                self.assertEqual((op[1], op[2] & 0xc7), (0x8d, 5))
                self.assertEqual(address + 7 + struct.unpack_from("<i", op, 3)[0], va)
        self.assertEqual(len(instructions), 1058)
        self.assertEqual(len(self.rows[0x446c22]["lea"]), 134)
        self.assertEqual(len(self.rows[0x60204f]["lea"]), 77)
        self.assertEqual(len(self.rows[0x9198b3]["lea"]), 52)
        self.assertEqual(sum(len(r["locations"]) for r in self.rows.values()), 247)
