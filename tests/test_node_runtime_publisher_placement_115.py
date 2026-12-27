"""Offline #115 publisher placement and rejection controls."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-publisher-placement"
spec = importlib.util.spec_from_file_location("publisher_placement", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


@unittest.skipUnless(v.peers.ELF.is_file(), "requires node #115")
class PublisherPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.u.load_target()
        cls.obj = v.inputs()
        cls.addresses, cls.sources = v.resolve(cls.image, cls.obj)
        cls.linked = (PACKET / "linked.bin").read_bytes()

    def test_replay(self):
        linked, report = v.calculate(self.image, self.obj)
        self.assertEqual(linked, self.linked)
        self.assertEqual(report, json.loads((PACKET / "comparison.json").read_bytes()))
        self.assertEqual((len(report["before"]), report["after"]), (40, []))
        row, = [w for w in json.loads(v.peers.SHARD.read_bytes())["windows"] if w["start"] == v.START]
        self.assertEqual(ROOT / row["source"]["path"], PACKET / "linked.bin")
        self.assertEqual(row["source"]["body_sha256"], v.peers.sha(linked))
        self.assertIsNone(row["relocations"])
        self.assertEqual(row["prior_candidate"], v.peers.shard(v.peers.load()[0])[0])

    def test_resolve_without_comparison_body(self):
        read = self.image.body
        def guard(addr, size):
            self.assertTrue(addr+size <= v.START or addr >= v.START+v.SIZE)
            return read(addr, size)
        with patch.object(self.image, "body", guard):
            addresses, _ = v.resolve(self.image, self.obj)
            self.assertEqual(v.place(self.obj, addresses), self.linked)

    def test_constant_aliases_and_normal_sender(self):
        aliases = self.sources["constants"]["81"]
        self.assertEqual(len(aliases), 8)
        for literal in aliases:
            changed = self.addresses.copy()
            changed[1] = int(literal, 16)
            self.assertEqual(v.place(self.obj, changed) == self.linked, literal == "0x458e48")
        for call in self.sources["initialized_sender_calls"]:
            changed = self.addresses.copy()
            changed[7] = int(call, 16)
            self.assertNotEqual(v.place(self.obj, changed), self.linked)

    def test_arc_permutations(self):
        for a, b in ((4, 5), (4, 6), (5, 6)):
            changed = self.addresses.copy()
            changed[a], changed[b] = changed[b], changed[a]
            self.assertNotEqual(v.place(self.obj, changed), self.linked)

    def test_redirect_each_operand(self):
        for i, r in enumerate(self.obj["rel"]):
            changed = self.addresses.copy()
            changed[i] += 1
            linked = v.place(self.obj, changed)
            self.assertNotEqual(linked, self.linked)
            off = r["offset"]
            self.assertEqual(linked[:off]+linked[off+4:], self.linked[:off]+self.linked[off+4:])

    def test_overlap_and_bad_addend(self):
        for edit in (dict(offset=69), dict(addend=0)):
            obj = copy.deepcopy(self.obj)
            obj["rel"][1].update(edit)
            with self.assertRaisesRegex(ValueError, "placeholder"):
                v.place(obj, self.addresses)

    def test_wrong_stack_slot(self):
        read = self.image.body
        def corrupt(addr, size):
            data = bytearray(read(addr, size))
            if addr == 0x2af45f0:
                data[0x1b20] ^= 8
            return bytes(data)
        with patch.object(self.image, "body", corrupt), self.assertRaisesRegex(ValueError, "lea rdi"):
            v.resolve(self.image, self.obj)

    def test_wrong_landing_pad(self):
        frame = self.image.frame(0x2cc1120)
        with patch.dict(frame, sites=[(0x1300, 36, 0, 0)]), self.assertRaisesRegex(ValueError, "cleanup"):
            v.resolve(self.image, self.obj)


if __name__ == "__main__":
    unittest.main()
