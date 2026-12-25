"""Check both calls to each nested blocking function and undo every reference."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import unittest

import capstone as cs

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from bole_rate115 import load_image
from byte_progress import compare, load_registry
from replaced_rows import placed_rows

HERE = Path("research/work-items/RE-001-node115-nested-blocking-captures")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(data):
    return sha256(data).hexdigest()


class NestedBlocking(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.im = load_image()
        cls.va, cls.text = cls.im.text_bytes()
        cls.doc = json.loads((ROOT / HERE / "comparison.json").read_bytes())
        cls.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        cls.md.detail = True

    def body(self, a):
        _, b = self.im.exact_fde(a)
        return self.text[a-self.va:b-self.va]

    def targets(self, start):
        result = Counter()
        for ins in self.md.disasm(self.body(start), start):
            for arg in ins.operands:
                if arg.type == cs.x86.X86_OP_MEM and arg.mem.base == cs.x86.X86_REG_RIP:
                    k = 9 if ins.mnemonic == "call" else 2
                    result[k, ins.address+ins.size+ins.disp] += 1
                if arg.type == cs.x86.X86_OP_IMM:
                    if ins.mnemonic == "call":
                        result[4, arg.imm] += 1
                    if ins.mnemonic == "mov" and arg.imm == -0x1130:
                        result[22, arg.imm] += 1
        return result

    def test_capture_layout_and_call_chain(self):
        self.assertEqual(digest(self.im.blob), TARGET)
        self.assertEqual(self.doc["target_sha256"], TARGET)
        roots = {r["start"] for r in self.doc["records"]}
        self.assertEqual(roots, {0x269ab70, 0x269ae20, 0x4e35990, 0x4e35c10, 0x4e35e90, 0x4e36140, 0x4e363c0})
        slots = self.targets(0x3915d30)
        self.assertEqual(self.im.relative()[0x64e61d0], 0x38c2e00)
        self.assertEqual(self.im.relative()[0x64df4a0], 0x635de30)
        for start, expected in self.doc["witnesses"].items():
            self.assertNotIn(int(start, 16), roots)
            self.assertEqual(digest(self.body(int(start, 16))), expected)
        for i, pair in enumerate([(0x2700cc0, 0x2701050), (0x4e44fd0, 0x4e46b50)]):
            common = self.targets(pair[0]) & self.targets(pair[1])
            group = self.doc["groups"][i]
            self.assertEqual(group["save"], [9, 0x64e61d0])
            self.assertEqual(group["release"], [9, 0x64df4a0])
            for role, field in group.items():
                self.assertIn(tuple(field), slots if role in ("save", "release") else common)
        seen = set()
        for r in self.doc["records"]:
            a = r["start"]
            self.assertEqual(self.targets(r["parent"])[4, a], 2)
            self.assertNotIn(r["parent"], roots | seen)
            seen.add(r["parent"])
            native = self.body(a)
            self.assertEqual(a+len(native), r["end"])
            self.assertEqual(digest(native), r["target_body_sha256"])
            wide = a in (0x4e35c10, 0x4e363c0)
            self.assertEqual(r["profile"], "wide" if wide else "compact")
            self.assertEqual(r["family"], {629: "slice", 639: "direct", 686: "extra"}[len(native)])
            self.assertIn(bytes.fromhex("4881c6") + struct.pack("<I", 0x1c78 if wide else 0x1108), native[:50])
            calls = [f for f in r["plan"] if f["role"] == "work"]
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0]["observed"], calls[1]["observed"])
            self.assertEqual(self.targets(a)[4, calls[0]["observed"]], 2)
            setup, = [f for f in r["plan"] if f["role"] == "scheduler"]
            self.assertEqual(len(self.body(setup["observed"])), 510 if a < 0x4000000 else 1169)

    def test_references_and_layout_controls(self):
        archive = (ROOT / HERE / "placed.bin").read_bytes()
        obj = (ROOT / HERE / "unlinked.bin").read_bytes()
        ids = {r["id"] for r in self.doc["records"]}
        rows = [r for r in load_registry(ROOT)["windows"] if r["id"] in ids]
        windows = {r["id"]: r for r in placed_rows(ROOT, rows, "RE-002-node115-foundation-scheduler-setup")}
        self.assertEqual(len(windows), 7)
        archive_path = HERE.parent / "RE-002-node115-foundation-scheduler-setup/previous.json"
        earlier = json.loads((ROOT / archive_path).read_bytes())
        n = total = resolved = raw_equal = 0
        for i, (r, bad) in enumerate(zip(self.doc["records"], self.doc["rejected"], strict=True)):
            a = r["start"]
            w = windows[r["id"]]
            prior_ref = w["prior_candidate"]
            self.assertEqual(prior_ref["path"], str(archive_path))
            w = earlier[prior_ref["pointer"][0]]
            self.assertEqual((w["id"], w["start"]), (r["id"], a))
            native = self.body(a)
            before, after = obj[n:n+len(native)], archive[n:n+len(native)]
            self.assertEqual((n, n), (w["source"]["offset"], r["source_offset"]))
            self.assertEqual(w["source"]["path"], str(HERE / "placed.bin"))
            self.assertEqual(w["relocations"]["pointer"], ["records", i, "relocations"])
            self.assertNotIn("dependency", w)
            self.assertEqual(w["component"], "foundation")
            self.assertEqual(digest(before), r["unlinked_sha256"])
            self.assertEqual(digest(after), w["source"]["body_sha256"])
            self.assertEqual(digest(after), r["source_body_sha256"])
            masks = [f["mask"] for f in r["plan"]]
            pending = [f["mask"] for f in r["plan"] if f["role"] in ("work", "scheduler")]
            self.assertEqual(pending, r["relocations"])
            self.assertEqual(len(pending), 3)
            self.assertEqual(compare(before, native, masks), r["original"])
            self.assertEqual(compare(after, native, pending), r["comparison"])
            self.assertTrue(r["comparison"]["relocation_qualified"])
            self.assertFalse(r["comparison"]["raw_equal"])
            self.assertEqual(bad["start"], a)
            self.assertNotEqual(bad["profile"], r["profile"])
            self.assertEqual(compare(bytes.fromhex(bad["raw_hex"]), native, masks), bad["original"])
            self.assertEqual(compare(bytes.fromhex(bad["linked_hex"]), native, pending), bad["comparison"])
            self.assertEqual(bad["comparison"]["non_relocation_difference_offsets"],
                             {629: [36, 37], 639: [31, 32], 686: [38, 39]}[len(native)])
            self.assertEqual(compare(bytes.fromhex(r["swapped_hex"]), native, pending), r["swapped"])
            self.assertFalse(r["swapped"]["relocation_qualified"])
            reverse = bytearray(after)
            for f in r["plan"]:
                field = f["mask"]
                pos, kind = field["offset"], field["kind"]
                d = f["observed"]
                self.assertEqual(struct.unpack_from("<i", native, pos)[0], d if kind == 22 else d-a-pos-4)
                if field in pending:
                    self.assertEqual(after[pos:pos+4], bytes(4))
                    continue
                self.assertEqual([kind, d], self.doc["groups"][r["region"]][f["role"]])
                if kind == 22:
                    ops = {"49c7c7": "4c8b3d", "49c7c4": "4c8b25", "48c7c1": "488b0d"}
                    reverse[pos-3:pos] = bytes.fromhex(ops[after[pos-3:pos].hex()])
                reverse[pos:pos+4] = bytes(4)
                shifted = bytearray(after)
                struct.pack_into("<i", shifted, pos, (d if kind == 22 else d-a-pos-4) + 8)
                control = compare(shifted, native, pending)
                self.assertFalse(control["relocation_qualified"])
                self.assertEqual(control["non_relocation_difference_offsets"], f["shifted_differences"])
                resolved += 1
            self.assertEqual(reverse, before)
            # Corrupting a non-operand byte must also fail even with the original masks.
            corrupt = bytearray(before)
            corrupt[0] ^= 1
            self.assertFalse(compare(corrupt, native, masks)["relocation_qualified"])
            n += len(native)
            raw_equal += r["original"]["raw_equal_bytes"]
            total += r["comparison"]["raw_equal_bytes"]
        self.assertEqual((n, len(obj), len(archive), resolved, raw_equal, total),
                         (4584, 4584, 4584, 198, 3727, 4523))
