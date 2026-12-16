"""RE-010. Five handlers with empty key sets and two sets of callees."""
import importlib.util
import json
from pathlib import Path
import unittest
import os

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-node115-evm-handlers"
SPEC = importlib.util.spec_from_file_location("evm_handlers_115", HERE / "verify.py")
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)


class EvmHandlers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        packet = json.loads((HERE / "records.json").read_text())
        raw = bytes.fromhex((HERE / "rebuilt.hex").read_text())
        cls.samples = {}
        with h.d.NODE.open("rb") as node:
            for row in packet["records"]:
                start, pos = row["start"], row["source_offset"]
                size = row["end"] - start
                node.seek(row["file_offset"])
                cls.samples[start] = (row["crate"], row["family"], row["index"], start,
                                      raw[pos:pos+size], node.read(size), row["relocations"])

    def test_complete_extents_and_unmatched_branches(self):
        h.verify()
        bindings = {}
        self.assertEqual(len(self.samples), 15)
        results = {va: h.check(*sample, bindings) for va, sample in self.samples.items()}
        unmatched = {va: len(r["non_relocation_difference_offsets"])
                     for va, r in results.items() if not r["relocation_qualified"]}
        self.assertEqual(unmatched, {0x2c0ba40: 13, 0x29491d0: 13, 0x543a8a0: 13, 0x2c1d590: 6})
        self.assertEqual(sum(r["non_relocation_bytes"] for va, r in results.items()
                             if va not in unmatched), 4352)
        self.assertEqual({v for k, v in bindings.items() if "10or_default17h" in k},
                         {0x2424400, 0x4da56b0})

    def test_each_linked_operand(self):
        count = 0
        for crate, family, index, start, body, target, fields in self.samples.values():
            for field in fields:
                with self.subTest(va=hex(start), pos=field["offset"]):
                    changed = bytearray(target)
                    changed[field["offset"]] ^= 1
                    with self.assertRaisesRegex(ValueError, "linked operand"):
                        h.check(crate, family, index, start, body, changed, fields, {})
                    count += 1
        self.assertEqual(count, 81)

    def test_timed_cannot_reuse_direct_binding(self):
        for direct, timed in [(0x283c900, 0x532fd80), (0x29491d0, 0x543a8a0),
                              (0x285f290, 0x534bb70), (0x283c890, 0x532fbf0),
                              (0x285e210, 0x50a5c20)]:
            *sample, fields = self.samples[timed]
            self.assertEqual(sample[4], self.samples[direct][4])
            for pos in range(len(fields)):
                changed = fields.copy()
                changed[pos] = self.samples[direct][-1][pos]
                with self.assertRaisesRegex(ValueError, "object relocation"):
                    h.check(*sample, changed, {})

    def test_control_flow_and_frame_differences_are_checked(self):
        for start, offset, error in [(0x2c1d590, 0x1a9, "prior-key edges"),
                                     (0x2c0ba40, 0x0d, "frame"),
                                     (0x29491d0, 0xd6, "frame"),
                                     (0x543a8a0, 0x67, "padding store")]:
            with self.subTest(va=hex(start), pos=offset):
                *head, body, target, fields = self.samples[start]
                changed = bytearray(body)
                changed[offset] ^= 1
                with self.assertRaisesRegex(ValueError, error):
                    h.check(*head, changed, target, fields, {})

    def test_local_guards_cannot_be_masked(self):
        for start, pos in [(0x283c900, 0x11), (0x29491d0, 0x1c),
                           (0x285f290, 0x0e), (0x283c890, 0x20),
                           (0x285e210, 0x15)]:
            with self.subTest(va=hex(start), pos=pos):
                *head, body, target, fields = self.samples[start]
                changed = bytearray(body)
                changed[pos] ^= 1
                with self.assertRaisesRegex(ValueError, "non-relocation difference"):
                    h.check(*head, changed, target, fields, {})



class ActionDispatchEvmHandlers115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-evm-handlers', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _B(bytes):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.expected(_S('ad_val_ref'), _S('central'), True)
        with self.assertRaises(ValueError):
            tool.bole_difference(_B(b'\x90' * 0x600), 1, 0)
        self.assertEqual(len(tool.expected('ad_val_ref', 'central', 18)), 12)

