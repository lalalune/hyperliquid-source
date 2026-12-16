import os
"""RE-010. Signer conversion, sub-account spot transfer and the two builder fee handlers."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-node115-signer-and-transfer-handlers"
SPEC = importlib.util.spec_from_file_location("signer_and_transfer_handlers_115", HERE / "verify.py")
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)


class SignerAndTransferHandlers(unittest.TestCase):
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
                                      raw[pos:pos+row["source_bytes"]],
                                      node.read(size), row["relocations"])


    def test_all_wrappers_and_transfer_graph(self):
        h.verify()
        bindings = {}
        self.assertEqual(len(self.samples), 11)
        results = {va: h.check(*sample, bindings) for va, sample in self.samples.items()}
        unequal = {va for va, r in results.items() if not r["relocation_qualified"]}
        self.assertEqual(unequal, {0x285e5c0})
        self.assertEqual(len(results[0x285e5c0]["instruction_offsets"]), 81)
        self.assertEqual(sum(r["non_relocation_bytes"] for va, r in results.items()
                             if va not in unequal), 6503)
        self.assertEqual({v for k, v in bindings.items() if "6decode17h" in k},
                         {0x1d73960, 0x5258e50})
        self.assertEqual({v for k, v in bindings.items() if "7approve17h" in k},
                         {0x2c69040, 0x55f43a0})

    def test_every_linked_operand(self):
        count = 0
        for crate, family, index, start, body, target, fields in self.samples.values():
            for pos in h.operands(target, start):
                with self.subTest(va=hex(start), pos=pos):
                    changed = bytearray(target)
                    changed[pos] ^= 1
                    with self.assertRaisesRegex(ValueError, "linked operand"):
                        h.check(crate, family, index, start, body, changed, fields, {})
                    count += 1
        self.assertEqual(count, 73)

    def test_timed_calls_have_distinct_bindings_except_for_fee_parser(self):
        for direct, timed in [(0x239ac10, 0x58c2ba0), (0x2398cc0, 0x58c1410),
                              (0x239daa0, 0x534b540)]:
            *sample, fields = self.samples[timed]
            self.assertEqual(sample[4], self.samples[direct][4])
            for pos, field in enumerate(fields):
                changed = fields.copy()
                changed[pos] = self.samples[direct][-1][pos]
                if direct == 0x2398cc0 and pos == 0:
                    self.assertEqual(changed[pos], field)
                else:
                    with self.assertRaisesRegex(ValueError, "object relocation"):
                        h.check(*sample, changed, {})

    def test_class_branches_and_error_cannot_change_in_unequal_body(self):
        *head, body, target, fields = self.samples[0x285e5c0]
        ops = h.d.decode(target, 0)
        switches = [at for at, op in ops.items() if op.mnemonic in ("je", "jne")]
        self.assertEqual(len(switches), 8)
        for pos in switches:
            changed = bytearray(target)
            changed[pos] ^= 1
            with self.assertRaisesRegex(ValueError, "transfer instruction|branch"):
                h.check(*head, body, changed, fields, {})
        changed = bytearray(target)
        changed[0x285e654-0x285e5c0+4] ^= 1
        with self.assertRaisesRegex(ValueError, "transfer instruction"):
            h.check(*head, body, changed, fields, {})

    def test_limits_cannot_be_relocated(self):
        for start, pos in [(0x2c186f0, 0x2c189f8+4), (0x239ac10, 0x239ac23+2),
                           (0x2398cc0, 0x2398cdb+3), (0x239daa0, 0x239dabd+2)]:
            with self.subTest(va=hex(start)):
                *head, body, target, fields = self.samples[start]
                changed = bytearray(body)
                changed[pos-start] ^= 1
                with self.assertRaisesRegex(ValueError, "non-relocation difference"):
                    h.check(*head, changed, target, fields, {})



class ActionDispatchSignerAndTransferHandlers115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-signer-and-transfer-handlers', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _B(bytes):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.expected(_S('x'), _S('central'), True)
        with self.assertRaises(ValueError):
            tool.operands(_B(b'\xc3'), True)
        with self.assertRaises(ValueError):
            tool.compile_handlers(_S('/nonexistent'))
        self.assertEqual(tool.operands(b'\xc3', 0), {})

