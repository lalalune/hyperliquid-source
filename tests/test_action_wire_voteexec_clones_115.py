"""Whole-FDE and corruption checks for VoteGlobal EE's deque try_fold."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-i3912-voteexec-clones"
spec = importlib.util.spec_from_file_location("vote_deque", HERE / "verify.py")
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)


class DequeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = proof.dispatch.Target(proof.dispatch.NODE.read_bytes())
        cls.objects = {v[0]: (HERE / v[0]).read_bytes() for v in proof.ROLES.values()}
        cls.saved = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        cls.obj = proof.uw.Object(cls.objects["fold.bin"])
        (_, cls.index, size), = proof.identify(cls.obj, proof.FOLD)
        cls.body = cls.obj.section(cls.index)
        cls.rel = proof.queue.fields(cls.obj, cls.index)

    @classmethod
    def tearDownClass(cls):
        del cls.image

    def test_whole_body_and_uncredited_controls(self):
        record = proof.evidence(self.image, self.objects)
        self.assertEqual(record, self.saved)
        candidate, = proof.candidate(record)["windows"]
        self.assertEqual((candidate["start"], candidate["end"]), (0x4fdbd10, 0x4fdc21a))
        self.assertEqual(candidate["dependency"], "rust-core")
        self.assertEqual(candidate["source"]["offset"], self.obj.sh[self.index][4])
        row, = record["records"]
        self.assertEqual(row["comparison"]["raw_difference_offsets"],
                         [1280, 1281, 1282, 1283, 1286, 1287, 1288, 1289])
        self.assertEqual(row["comparison"]["equal_non_relocation_bytes"], 1282)
        self.assertEqual([r["start"] for r in record["controls"]], [0x5845e40, 0x561b850, 0x5b40120])
        self.assertEqual([r["site"] for r in record["target_edges"] if r["target"] == proof.FOLD],
                         [0x58460f8])

    def test_every_target_byte_and_omitted_relocations(self):
        target = bytearray(self.image.body(proof.FOLD))
        masked = {i["offset"] + x for i in self.rel for x in range(i["width"])}
        for i in range(len(target)):
            target[i] ^= 1
            msg = "destination" if i in masked else "outside compiler"
            with self.assertRaisesRegex(ValueError, msg):
                proof.match(self.image, self.body, target, self.rel)
            target[i] ^= 1
        for field in self.rel:
            with self.assertRaisesRegex(ValueError, "outside compiler"):
                proof.match(self.image, self.body, target, [field])

    def test_panic_slot_and_location(self):
        for slot, detail in [(0x64df520, "panic slot"), (0x64a0dc8, "Location")]:
            with patch.dict(self.image.rela, {slot: self.image.rela[slot] + 1}), \
                    self.assertRaisesRegex(ValueError, detail):
                proof.match(self.image, self.body, self.image.body(proof.FOLD), self.rel)
        for modified in ({"kind": 4}, {"addend": 0}, {"offset": 1279}):
            with self.assertRaisesRegex(ValueError, "compiler fields"):
                proof.location(self.obj, self.index, [self.rel[0] | modified, self.rel[1]])


if __name__ == "__main__":
    unittest.main()
