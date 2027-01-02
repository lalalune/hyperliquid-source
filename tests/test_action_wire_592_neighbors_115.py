"""RE-005 #3912. Verify the two ABCI worker checks in the mapped action-wire gap."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-592-neighbors"
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(b):
    return hashlib.sha256(b).hexdigest()


class CompilerEvidence(unittest.TestCase):
    def test_unlinked_objects_and_rela_sections(self):
        doc = json.loads((PACKET / "comparison.json").read_bytes())
        self.assertEqual(doc["sha256"], SHA)
        self.assertEqual([r["start"] for r in doc["records"]], [0x5921480, 0x5921E20])
        for key, h, swapped in [("source", "source_sha256", False),
                                ("swapped_source", "swapped_sha256", True)]:
            raw = (PACKET / doc[key]).read_bytes()
            self.assertEqual(digest(raw), doc[h])
            self.assertEqual(raw[:6], b"\x7fELF\x02\x01")
            self.assertEqual(struct.unpack_from("<HH", raw, 16), (1, 62))
            offset, = struct.unpack_from("<Q", raw, 40)
            count, = struct.unpack_from("<H", raw, 60)
            sh = [struct.unpack_from("<IIQQQQIIQQ", raw, offset+i*64) for i in range(count)]
            for parent in doc["records"]:
                r = parent["swapped"] if swapped else parent
                off, size = r["source_offset"], r["source_length"]
                self.assertEqual(size, parent["end"] - parent["start"])
                self.assertEqual(size, 2450)
                code = raw[off:off+size]
                self.assertEqual(digest(code), r["source_body_sha256"])
                index, = [i for i, s in enumerate(sh) if s[1] == 1 and s[4:6] == (off, size)]
                self.assertTrue(sh[index][2] & 4)
                rela, = [s for s in sh if s[1] == 4 and s[7] == index]
                self.assertEqual((rela[5], rela[9]), (26*24, 24))
                fields = []
                for at, info, add in struct.iter_unpack("<QQq", raw[rela[4]:rela[4]+rela[5]]):
                    self.assertEqual(code[at:at+4], bytes(4))
                    self.assertEqual(add, -4)
                    fields.append(dict(offset=at, width=4, kind=info & 0xffffffff, addend=add))
                self.assertEqual(fields, r["relocations"])
                self.assertEqual(r["comparison"]["relocation_qualified"], not swapped)
                self.assertEqual(r["comparison"]["non_relocation_difference_offsets"],
                                 list(range(0x86A, 0x875)) if swapped else [])


@unittest.skipUnless(importlib.util.find_spec("capstone") and NODE.is_file(),
                     "Capstone and the authenticated node #115 are required for target replay")
class TargetEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("abci_precheck_115", PACKET / "check.py")
        cls.c = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.c)
        cls.img = cls.c.uw.load_target()
        cls.raw = (PACKET / "pair.bin").read_bytes()
        cls.obj = cls.c.uw.Object(cls.raw)
        cls.doc = cls.c.document(cls.img, cls.raw, (PACKET / "swapped.bin").read_bytes())

    def test_replay_and_registry_pointers(self):
        self.assertEqual(self.c.wire(self.doc), (PACKET / "comparison.json").read_text(encoding='utf-8'))
        proposal = self.c.shard(self.doc)
        self.assertEqual(len(proposal["windows"]), 2)
        for w in proposal["windows"]:
            key, index, leaf = w["relocations"]["pointer"]
            row = self.doc[key][index]
            self.assertEqual(leaf, "relocations")
            self.assertEqual(w["component"], "abci")
            for field in ("start", "end", "source_offset"):
                self.assertIs(type(row[field]), int)
            self.assertEqual((w["start"], w["end"]), (row["start"], row["end"]))
            self.assertEqual(w["source"]["offset"], row["source_offset"])
            self.assertEqual(w["source"]["body_sha256"], row["source_body_sha256"])
            self.assertEqual(row["comparison"]["raw_equal_bytes"], 2355)
            self.assertEqual(row["comparison"]["equal_non_relocation_bytes"], 2346)

    def test_object_addend_and_field_corruption(self):
        for root in ("timed", "recording"):
            index, = [i for names, i, _, _ in self.obj.functions() if root in names]
            rel = self.obj.rela[index][4]
            code = self.obj.sh[index][4]
            for at in (rel+8, rel+16, code+0x84):
                damaged = bytearray(self.raw)
                damaged[at] ^= 1
                with self.subTest(root=root, at=at), self.assertRaises(AssertionError):
                    self.c.object_row(self.c.uw.Object(bytes(damaged)), root, self.doc["words"])

    def test_callee_data_and_external_slot_redirection(self):
        for row in self.doc["records"]:
            a = row["start"]
            slots = self.c.target_operands(self.c.decode(self.img, a))
            source = self.raw[row["source_offset"]:row["source_offset"]+2450]
            for at in (0x84, 0x1B7, 0x458, 0x50C, 0x656, 0x732, 0x988, 0x98E):
                kind, addr = slots[at]
                with self.subTest(root=hex(a), field=hex(at)), self.assertRaises(AssertionError):
                    self.c.bind(self.img, a, row, source, {**slots, at: (kind, addr+1)})
            wrong = copy.deepcopy(row)
            wrong["roles"][0]["role"] = "multi_recording" if a == 0x5921E20 else "multi_timed"
            with self.assertRaises(AssertionError):
                self.c.bind(self.img, a, wrong, source, slots)

    def test_unwind_and_landing_pad_corruption(self):
        for row in self.doc["records"]:
            frame = row["target_frame"]
            for key, edit in (("sites", [(0, 2450, 0, 0)]), ("personality", "other"),
                              ("lsda", frame["lsda"][:-1]), ("range", 2449),
                              ("cfa", frame["cfa"][:-1]), ("filters", {})):
                with self.subTest(key=key), self.assertRaises(AssertionError):
                    self.c.frames(row["source_frame"], {**frame, key: edit})

    def test_worker_guard_and_call_corruption(self):
        for a, (_, worker, _) in self.c.ROUTES.items():
            original = self.c.body(self.img, worker)
            for off in (0x23F, 0x243, 0x261, 0x269):
                changed = bytearray(original)
                changed[off] ^= 1
                with self.subTest(at=hex(worker+off)), patch.object(self.c, "body", return_value=bytes(changed)):
                    with self.assertRaises(AssertionError):
                        self.c.caller(self.img, a)


if __name__ == "__main__":
    unittest.main()
