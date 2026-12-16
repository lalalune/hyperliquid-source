"""RE-010. Admission collector and local exchange transfer controls."""
import os
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-node115-transfer-handlers"
SPEC = importlib.util.spec_from_file_location("transfer_handlers_115", HERE / "verify.py")
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)


class TransferHandlers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        packet = json.loads((HERE / "records.json").read_text())
        raw = bytes.fromhex((HERE / "rebuilt.hex").read_text())
        cls.bindings = {r["source_symbol"]: r["start"] for r in packet["records"]}
        cls.samples = {}
        cls.tables = {}
        cls.controls = {}
        with h.d.NODE.open("rb") as node:
            for r in packet["records"]:
                name, pos = r["name"], r["source_offset"]
                size = r["end"] - r["start"]
                node.seek(r["file_offset"])
                cls.samples[name] = raw[pos:pos+size], node.read(size), r["relocations"]
                if name in h.TABLES:
                    node.seek(r["table_offset"])
                    cls.tables[name] = node.read(h.TABLES[name][1]*20), r["extras"]["table_addends"]
            for start, group in h.sites().items():
                item = packet["observations"]["bodies"][hex(start)]
                node.seek(item["file_offset"])
                cls.controls[start] = node.read(item["end"]-start), group

    def test_six_paths_and_five_library_instantiations(self):
        h.verify()
        result = [h.check(name, *row, self.bindings.copy()) for name, row in self.samples.items()]
        self.assertEqual(len(result), 5)
        self.assertTrue(all(r["relocation_qualified"] for r in result))
        self.assertEqual(sum(r["bytes"] for r in result), 3512)
        self.assertEqual(sum(r["non_relocation_bytes"] for r in result), 3316)
        self.assertEqual(sum(r["raw_equal_bytes"] for r in result), 3317)
        self.assertEqual(sum(len(g) for _, g in self.controls.values()), 236)

    def test_each_linked_operand(self):
        for name, (body, target, fields) in self.samples.items():
            for field in fields:
                with self.subTest(name=name, offset=field["offset"]):
                    changed = bytearray(target)
                    changed[field["offset"]] ^= 1
                    with self.assertRaisesRegex(ValueError, "linked operand"):
                        h.check(name, body, changed, fields, self.bindings.copy())

    def test_every_table_edge_and_pc_relative_addend(self):
        for name, (data, addends) in self.tables.items():
            body = self.samples[name][1]
            for i in range(len(addends)):
                with self.subTest(name=name, index=i):
                    changed = bytearray(data)
                    changed[4*i] ^= 1
                    with self.assertRaisesRegex(ValueError, "jump target"):
                        h.check_table(name, body, changed, addends)
                    bad = addends.copy()
                    bad[i] += 1
                    with self.assertRaisesRegex(ValueError, "jump target"):
                        h.check_table(name, body, data, bad)
        body, target, fields = self.samples["insert"]
        swapped = [dict(f) for f in fields]
        swapped[1]["addend"] = swapped[0]["addend"]
        with self.assertRaisesRegex(ValueError, "object relocation"):
            h.check("insert", body, target, swapped, self.bindings.copy())

    def test_transfer_specific_guards_and_amount_modes(self):
        for addr in [0x2457b5d, 0x2457b81, 0x245b7b1, 0x245b7e0, 0x283ca4a, 0x283ca6b,
                     0x2c336c3, 0x2c33791, 0x2c3634a, 0x2c36455, 0x2c335bc, 0x246cf96,
                     0x150d667, 0x150d675, 0x150d6a3, 0x5c4db1f, 0x2c00539, 0x3c4a845]:
            with self.subTest(addr=hex(addr)):
                (start, body, group), = [(s, b, g) for s, (b, g) in self.controls.items() if addr in g]
                changed = bytearray(body)
                ins = h.d.decode(body, start)[addr]
                changed[addr-start+ins.size-1] ^= 1
                with self.assertRaisesRegex(ValueError, "transfer instruction"):
                    h.check_sites(start, changed, group)

    def test_token_discriminant_and_allocation_size(self):
        body, target, fields = self.samples["vector"]
        for addr in (0x3dd26b5, 0x3dd2729, 0x3dd2785):
            start = h.FAMILIES["vector"][0]
            ins = h.d.decode(body, start)[addr]
            changed = bytearray(body)
            changed[addr-start+ins.size-1] ^= 1
            with self.assertRaisesRegex(ValueError, "non-relocation difference"):
                h.check("vector", changed, target, fields, self.bindings.copy())



class ActionDispatchTransferHandlers115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-transfer-handlers', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _B(bytes):
            pass
        class _D(dict):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.expected(_S('set'))
        with self.assertRaises(ValueError):
            tool.check_sites(True, _B(b'\xc3'), _D({}))
        with self.assertRaises(ValueError):
            tool.compile_keys(_S('/nonexistent'))
        with self.assertRaises(ValueError):
            tool.verify(write=1)
        self.assertEqual(len(tool.expected('set')), 7)

