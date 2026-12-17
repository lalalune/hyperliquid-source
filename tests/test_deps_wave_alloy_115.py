"""RE-002 / #3929 Alloy identifier comparisons and corruption controls."""
import json
from pathlib import Path
import runpy
import struct
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-deps-wave-alloy"
m = runpy.run_path(str(PACKET / "replay.py"))


class AlloyVisitors(unittest.TestCase):
    def test_complete_comparison(self):
        code, report = m["replay"]()
        self.assertEqual(code, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(json.loads(json.dumps(report)), json.loads((PACKET / "comparison.json").read_text()))
        rows = report["records"]
        self.assertEqual((len(rows), len(code)), (11, 14089))
        self.assertEqual(sum(sum(r["cases"]) for r in rows), 262)
        self.assertEqual(sum(len(r["fields"]) for r in rows), 42)
        self.assertTrue(all(r["after"]["raw_equal"] for r in rows))
        rejects = [alt for r in rows for alt in r["rejected"]]
        self.assertEqual([alt["comparison"]["raw_equal_bytes"] for alt in rejects], [981]*5)

    def test_table_addends_and_bounds(self):
        tables = next(t for _, _, _, t, _ in m["inputs"]() if len(t) == 3)
        base, start = 0x7c9a7c, 0x433aa60
        table = m["table_bytes"](start, base, tables)
        find = m["find_tables"]
        self.assertEqual(find(table, base, {start}, tables), {start: base})
        self.assertEqual(find(table[:-1], base, {start}, tables), {})
        for off in range(0, len(table), 4):
            bad = bytearray(table)
            bad[off] ^= 1
            self.assertFalse(find(bad, base, {start}, tables))
        repeat = m["table_bytes"](start, base+len(table), tables)
        with self.assertRaisesRegex(ValueError, "ambiguous dispatch"):
            find(table+repeat, base, {start}, tables)

    def test_vectors_and_opcodes(self):
        _, raw, fields, _, literals = next(v for v in m["inputs"]() if v[-1])
        pool = b"".join(literals.values())
        with self.assertRaisesRegex(ValueError, "ambiguous vector"):
            m["constants"](pool+pool[-16:], 0, literals)
        with self.assertRaisesRegex(ValueError, "anchor"):
            m["constants"](pool*2, 0, literals)
        vectors = m["constants"](pool, 0, literals)
        code = m["place"](raw, fields, 0x10000, 0x1000, vectors)
        self.assertEqual(struct.unpack_from("<i", code, 20)[0], 0x1000-0x10000-24)
        corrupt = bytes([code[0]^1])+code[1:]
        self.assertFalse(m["compare"](raw, corrupt, fields)["relocation_qualified"])
