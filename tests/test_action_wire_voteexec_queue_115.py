"""Replay and mutate the #115 EE queue and its compiler-generated clone closure."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-i3912-voteexec-queue"
spec = importlib.util.spec_from_file_location("vote_queue", HERE / "verify.py")
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)
from gnu_binutils import requires_gnu


class VoteQueueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = proof.dispatch.Target(proof.dispatch.NODE.read_bytes())
        cls.objects = {k: (HERE / k).read_bytes() for k in proof.OBJECTS}
        cls.saved = json.loads((HERE / "records.json").read_text(encoding='utf-8'))

    @classmethod
    def tearDownClass(cls):
        del cls.image

    def test_full_closure_and_caller(self):
        record = proof.measure(self.image, self.objects)
        self.assertEqual(record, {k: v for k, v in self.saved.items() if k != "attribution"})
        item, = proof.candidate(record)["windows"]
        self.assertEqual(item["dependency"], "rust-core")
        self.assertEqual((item["start"], item["end"]), (0x561b850, 0x561ba31))
        comparison = record["records"][0]["comparison"]
        self.assertEqual(comparison["raw_equal_bytes"], 475)
        self.assertEqual(comparison["equal_non_relocation_bytes"], 473)
        self.assertEqual(comparison["raw_difference_offsets"], [471, 472, 473, 477, 478, 479])
        self.assertEqual(len(record["object_edges"]["source_closure_calls"]), 4)
        self.assertEqual(sum(e["target"] == proof.START for e in record["target_edges"]), 4)
        self.assertEqual(record["controls"][0]["comparison"], "different lengths")
        self.assertFalse(record["controls"][1]["comparison"]["relocation_qualified"])
        for item in record["controls"][2:]:
            self.assertTrue(item["comparison"]["relocation_qualified"])
        negative = json.loads((HERE / "negative.json").read_text(encoding='utf-8'))
        self.assertEqual([d["size"] for d in negative], [464, 478])

    def test_mutate_each_target_byte_and_omit_each_relocation(self):
        obj, _, section, rel = proof.source(self.objects["helper.bin"])
        body = obj.section(section)
        target = bytearray(self.image.body(proof.START))
        masked = {r["offset"]+i for r in rel for i in range(r["width"])}
        self.assertEqual(len(masked), 8)
        for i in range(len(target)):
            target[i] ^= 1
            message = "destination" if i in masked else "outside compiler"
            with self.assertRaisesRegex(ValueError, message):
                proof.match_body(self.image, body, target, rel)
            target[i] ^= 1
        for i in range(2):
            with self.assertRaisesRegex(ValueError, "outside compiler"):
                proof.match_body(self.image, body, target, rel[i:i+1])

    def test_reference_targets_and_dynamic_examples(self):
        body = self.image.body(proof.START)
        _, _, _, fields = proof.source(self.objects["helper.bin"])
        with patch.dict(self.image.rela, {0x64df520: 0x1680c10}), \
                self.assertRaisesRegex(ValueError, "panic slot"):
            proof.reference_targets(self.image, body, fields)
        self.assertEqual(proof.tables(self.image), self.saved["attribution"]["tables"])
        with patch.dict(self.image.rela, {0x6404028: 0x161c4c0}), \
                self.assertRaisesRegex(ValueError, "Bytes vtable"):
            proof.tables(self.image)

    @requires_gnu("objdump")
    def test_three_arms_and_visitor_order(self):
        result = proof.attribution(self.image, self.objects, HERE / "queue.bin")
        self.assertEqual(result, self.saved["attribution"])
        self.assertEqual([r["pending"] for r in result["arms"]], [0x3760, 0x3760, 0x42d0])
        self.assertEqual(result["descriptor"]["inner_offsets"], [32, 80, 64, 72, 0])
        with patch.dict(self.image.rela, {0x646a9c0+24: 0x44fe2f0}), \
                self.assertRaisesRegex(ValueError, "option"):
            proof.field_types(self.image)

    @requires_gnu("objdump")
    def test_drop_omission_and_queue_polarity(self):
        ops = proof.source_ops(self.objects, HERE / "queue.bin")
        shape = proof.arm_shape(ops, "rdi", 0, 0, True)
        for pc in [shape["clear"], *shape["indirect"]]:
            with patch.dict(ops, {pc: "nop"}), self.assertRaises(ValueError):
                proof.arm_shape(ops, "rdi", 0, 0, True)
        sequence = list(ops)
        flag = sequence[sequence.index(shape["copy"][0])+2]
        with patch.dict(ops, {flag: ops[flag].replace("je ", "jne ")}), \
                self.assertRaisesRegex(ValueError, "conditional edge"):
            proof.arm_shape(ops, "rdi", 0, 0, True)


if __name__ == "__main__":
    unittest.main()
