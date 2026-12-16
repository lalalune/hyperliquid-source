import os
"""RE-010. The class exemption uses full addresses and two ordered tables."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-node115-special-addresses"
SPEC = importlib.util.spec_from_file_location("class_addresses_115", HERE / "verify.py")
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)


class SpecialAddresses(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        packet = json.loads((HERE / "records.json").read_text())
        cls.rows = {r["start"]: r for r in packet["records"]}
        cls.symbols = {a: r["source_symbol"] for a, r in cls.rows.items()}
        cls.raw = bytes.fromhex((HERE / "rebuilt.hex").read_text())
        cls.node = h.d.read_target(h.d.NODE.read_bytes())

    def sample(self, start):
        row = self.rows[start]
        pos = row["source_offset"]
        return (self.raw[pos:pos+row["source_bytes"]],
                h.data(self.node, start, row["end"]-start), row["relocations"])

    def test_complete_coverage_and_extent(self):
        h.verify()
        self.assertEqual(set(self.rows), {h.KEYS, h.SPECIAL, h.WITHIN})
        for start, exact in [(h.KEYS, 705), (h.SPECIAL, 642)]:
            original, target, fields = self.sample(start)
            self.assertEqual(h.d.compare(original, target, fields)["equal_non_relocation_bytes"],
                             exact)
            changed = bytearray(original)
            changed[0] ^= 1
            self.assertFalse(h.d.compare(changed, target, fields)["relocation_qualified"])
        result = self.rows[h.WITHIN]["comparison"]
        self.assertFalse(result["relocation_qualified"])
        self.assertEqual((result["source_bytes"], result["target_bytes"]), (248, 249))
        self.assertEqual(len(self.rows[h.WITHIN]["comparisons"]), 42)
        with self.assertRaisesRegex(ValueError, "digest"):
            h.d.read_target(self.raw)

    def test_key_table_and_every_literal(self):
        row = self.rows[h.KEYS]
        table = row["target_entries"]
        original, target, fields = self.sample(h.KEYS)
        ops = h.d.decode(target, h.KEYS)
        independent = json.loads(h.ITER.read_text())

        def check(order, refs):
            return h.key_cases(self.node, order, ops, refs, independent)

        self.assertEqual(check(table, fields), row["cases"])
        for i in range(30):
            other = table.copy()
            other[i] = table[(i+1) % 30]
            with self.assertRaisesRegex(ValueError, "order"):
                check(other, fields)
        for i in range(1, 30):
            altered = fields.copy()
            altered[i] = dict(fields[i], literal=("01" if fields[i]["literal"][:2] == "00"
                                                  else "00") + fields[i]["literal"][2:])
            with self.assertRaisesRegex(ValueError, "literal value"):
                check(table, altered)

    def test_class_loads_calls_and_tail_jump(self):
        count = 0
        for start in (h.SPECIAL, h.WITHIN):
            original, target, fields = self.sample(start)
            for offset, _, _ in self.rows[start]["target_operands"]:
                changed = bytearray(target)
                changed[offset] ^= 1
                with self.assertRaises(ValueError):
                    h.check_fields(start, original, changed, fields, self.symbols)
                count += 1
            with self.assertRaises(ValueError):
                h.check_fields(start, original, target, fields[:-1], self.symbols)
        self.assertEqual(count, 16)

    def test_wrong_final_family_table_entry(self):
        _, target, _ = self.sample(h.WITHIN)
        table = self.rows[h.WITHIN]["target_entries"].copy()
        table[5] = table[3]
        with self.assertRaisesRegex(ValueError, "range"):
            h.ranges.run(target, h.d.decode(target, h.WITHIN), table)



class ActionDispatchSpecialAddresses115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-special-addresses', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _D(dict):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.load(_S('x'), _S('/nonexistent'))
        with self.assertRaises(ValueError):
            tool.data_literal(_D({'symbol': '.LCPI', 'section': '.rodata.x', 'literal': '00' * 16}), True, _S('movdqa'))
        self.assertTrue(tool.data_literal({'symbol': '.LCPI', 'section': '.rodata.x', 'literal': '00' * 16}, 0, 'movdqa'))

