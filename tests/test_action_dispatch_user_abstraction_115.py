"""RE-010. Check both sets of callee addresses and all user abstraction entries."""
import os
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-node115-user-abstraction"
SPEC = importlib.util.spec_from_file_location("user_abstraction_115", HERE / "verify.py")
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)


class UserAbstraction(unittest.TestCase):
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
                cls.samples[start] = (row["crate"], row["family"], start,
                                      raw[pos:pos+size], node.read(size), row["relocations"])

    def test_whole_functions_and_both_sets_of_handlers(self):
        h.verify()
        bindings = {}
        results = [h.check(*sample, bindings) for sample in self.samples.values()]
        self.assertEqual(len(results), 11)
        self.assertTrue(all(r["relocation_qualified"] for r in results))
        self.assertEqual(sum(r["non_relocation_bytes"] for r in results), 7175)
        self.assertEqual({v for k, v in bindings.items() if "authorize17h" in k},
                         {0x2c00d20, 0x54edf00})
        self.assertEqual({v for k, v in bindings.items() if "6update17h" in k},
                         {0x2c767d0, 0x560eb10})

    def test_all_linked_operands(self):
        for crate, family, start, body, target, fields in self.samples.values():
            for field in fields:
                with self.subTest(va=hex(start), offset=field["offset"]):
                    changed = bytearray(target)
                    changed[field["offset"]] ^= 1
                    with self.assertRaisesRegex(ValueError, "linked operand"):
                        h.check(crate, family, start, body, changed, fields, {})

    def test_cannot_reuse_a_direct_binding_in_the_timed_handlers(self):
        for direct, timed in [(0x2399630, 0x58c1e20), (0x2399a10, 0x58c2160),
                              (0x23997d0, 0x5344f90)]:
            *sample, fields = self.samples[timed]
            self.assertEqual(sample[3], self.samples[direct][3])
            for pos in (0, 1):
                changed = fields.copy()
                changed[pos] = self.samples[direct][-1][pos]
                with self.assertRaisesRegex(ValueError, "object relocation"):
                    h.check(*sample, changed, {})

    def test_account_error_mode_and_flag_bytes(self):
        for start, pos in [(0x2c00d20, 0x128), (0x2c00d20, 0x12b),
                           (0x2399630, 0xa5), (0x2399630, 0xcc),
                           (0x2399a10, 0xb8), (0x23997d0, 0xa2)]:
            with self.subTest(va=hex(start), offset=pos):
                crate, family, _, body, target, fields = self.samples[start]
                changed = bytearray(body)
                changed[pos] ^= 1
                with self.assertRaisesRegex(ValueError, "non-relocation difference"):
                    h.check(crate, family, start, changed, target, fields, {})



class ActionDispatchUserAbstraction115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-user-abstraction', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.expected(_S('ad_val_ref'), _S('authorize'))
        with self.assertRaises(ValueError):
            tool.compile_handlers(_S('/nonexistent'))
        with self.assertRaises(ValueError):
            tool.verify(write=1)
        self.assertEqual(len(tool.expected('ad_val_ref', 'authorize')), 4)

