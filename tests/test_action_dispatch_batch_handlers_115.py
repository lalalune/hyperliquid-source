"""RE-010. Central batches and the converted inputs to both per-item loops."""
import importlib.util
import json
from pathlib import Path
import unittest
import os

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-node115-batch-handlers"
SPEC = importlib.util.spec_from_file_location("batch_handlers_115", HERE / "verify.py")
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)


class BatchHandlers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        packet = json.loads((HERE / "records.json").read_text())
        raw = bytes.fromhex((HERE / "rebuilt.hex").read_text())
        cls.samples = {}
        cls.downstream = {}
        with h.d.NODE.open("rb") as node:
            for row in packet["records"]:
                start, pos = row["start"], row["source_offset"]
                size = row["end"] - start
                node.seek(row["file_offset"])
                cls.samples[row["index"]] = start, raw[pos:pos+size], node.read(size), row["relocations"]
            for start in h.SITES:
                node.seek(start - 4096)
                end = packet["downstream"]["bodies"][hex(start)]["end"]
                cls.downstream[start] = node.read(end - start)
        cls.keys = [bytes.fromhex(row["key"]) for row in packet["downstream"]["tracked_users"]]

    def test_two_qualified_and_one_branch_difference(self):
        h.verify()
        bindings = {}
        results = {index: h.check(index, *sample, bindings)
                   for index, sample in self.samples.items()}
        self.assertEqual([i for i, r in results.items() if r["relocation_qualified"]], [3, 4])
        self.assertEqual(sum(results[i]["non_relocation_bytes"] for i in [3, 4]), 2639)
        self.assertEqual(len(results[2]["non_relocation_difference_offsets"]), 77)
        self.assertEqual(len([k for k in bindings if "collect_keys" in k]), 3)

    def test_all_linked_operands_and_distinct_collectors(self):
        for i, (start, body, target, fields) in self.samples.items():
            for field in fields:
                with self.subTest(index=i, offset=field["offset"]):
                    changed = bytearray(target)
                    changed[field["offset"]] ^= 1
                    with self.assertRaisesRegex(ValueError, "linked operand"):
                        h.check(i, start, body, changed, fields, {})
        bindings = {}
        h.check(3, *self.samples[3], bindings)
        start, body, target, fields = self.samples[4]
        merged = [dict(f) for f in fields]
        merged[3]["symbol"] = self.samples[3][3][3]["symbol"]
        with self.assertRaisesRegex(ValueError, "inconsistent symbol"):
            h.check(4, start, body, target, merged, bindings)

    def test_conditional_edge_is_not_masked(self):
        _, body, target, _ = self.samples[2]
        self.assertEqual(h.prior_branch(body, target)["instructions"], 332)
        changed = bytearray(body)
        self.assertEqual(changed[0x227], 0x75)
        changed[0x227] = 0x74
        with self.assertRaisesRegex(ValueError, "unequal prior-key edges"):
            h.prior_branch(changed, target)
        changed = bytearray(body)
        changed[0x16f] ^= 1
        with self.assertRaisesRegex(ValueError, "other instruction"):
            h.prior_branch(changed, target)

    def test_counter_mode_kind_conversions_and_steps(self):
        for start, at in [(0x2cf02c0, 0x2cf038c), (0x2702b60, 0x2702c8a),
                          (0x231c580, 0x231c62e), (0x231aec0, 0x231af81),
                          (0x2c2c470, 0x2c2c510), (0x2c2f7d0, 0x2c2f87c),
                          (0x2c2c470, 0x2c2c505), (0x2c2f7d0, 0x2c2f8aa),
                          (0x2704e50, 0x2704f17), (0x231d1c0, 0x231d1dd)]:
            with self.subTest(va=hex(at)):
                data = bytearray(self.downstream[start])
                op = h.d.decode(data, start)[at]
                data[at-start+op.size-1] ^= 1
                with self.assertRaisesRegex(ValueError, "downstream instruction"):
                    h.check_sites(start, data)

    def test_both_groups_and_excluded_nonce_addresses(self):
        source = (ROOT / "src/l1-shared/src/nonce_set.rs").read_text()
        h.verify_sets(self.keys, source)
        for i in range(16):
            keys = self.keys.copy()
            keys[i] = keys[i][:19] + bytes([keys[i][-1] ^ 1])
            with self.assertRaisesRegex(ValueError, "two caller sets"):
                h.verify_sets(keys, source)
        with self.assertRaisesRegex(ValueError, "two caller sets"):
            h.verify_sets(self.keys + [bytes(20)], source)



class ActionDispatchBatchHandlers115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-batch-handlers', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _L(list):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.expected(True)
        with self.assertRaises(ValueError):
            tool.verify_sets(_L([]), _S('x'))
        with self.assertRaises(ValueError):
            tool.compile_handlers(_S('/nonexistent'))
        self.assertEqual(len(tool.expected(3)), 16)

