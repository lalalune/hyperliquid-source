"""Issue #3909. Bind both 79-name arrays and the integrated Rust code."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import unittest

HERE = (Path(__file__).resolve().parents[1] /
        "research/work-items/RE-015-node115-constants-lazy-selectors/names")
V = runpy.run_path(str(HERE / "verify.py"))


class NameTables(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((HERE / "records.json").read_bytes())
        cls.image = V["PARENT"]["ELF"].read_bytes()
        cls.frames, sec, cls.links = V["PARENT"]["index"](cls.image)
        cls.areas = [sec[s] for s in (".text", ".rodata", ".data.rel.ro")]

    def read(self, va, length):
        area, = [a for a in self.areas if a["address"] <= va and
                 va+length <= a["address"]+a["size"]]
        pos = area["offset"]+va-area["address"]
        return self.image[pos:pos+length]

    def test_both_descriptor_arrays_and_equal_length_swaps(self):
        names = [s.encode() for s in self.report["names"]]
        storage = b"".join(struct.pack("<QQ", 0, len(n)) for n in names)
        self.assertEqual(sha256(storage).hexdigest(), self.report["storage_sha256"])
        pointers = self.report["pointers"]
        self.assertEqual(sum(a == b for a, b in zip(*pointers)), 15)
        for base, expected in zip(V["TABLES"], pointers, strict=True):
            self.assertEqual(V["table_entries"](base, storage, names, self.read, self.links),
                             expected)
            wrong = {base+i*16: p for i, p in enumerate(expected)}
            wrong[base], wrong[base+16*9] = wrong[base+16*9], wrong[base]
            self.assertEqual(len(names[0]), len(names[9]))
            with self.assertRaises(ValueError):
                V["table_entries"](base, storage, names, self.read, wrong)
            with self.assertRaises(ValueError):
                V["table_entries"](base, storage[:-1], names, self.read, self.links)

    def test_code_and_jump_entries(self):
        self.assertEqual(V["PARENT"]["SHA"], self.report["sha256"])
        self.assertEqual(self.links[self.report["pad"]], 0x167FA70)
        source = (HERE / "source.bin").read_bytes()
        self.assertEqual(len(source), 3927)
        for r, start, table, count in zip(self.report["records"], [V["DISPLAY"], V["PARSE"]],
                                           [0x481BD0, 0x481D0C], [79, 12], strict=True):
            self.assertEqual((r["start"], r["table"]), (start, table))
            size = self.frames[start]["end"]-start
            self.assertEqual(r["size"], size)
            raw = source[r["offset"]:r["offset"]+size]
            target = self.read(start, size)
            self.assertEqual(sha256(raw).hexdigest(), r["before"])
            self.assertEqual(sha256(target).hexdigest(), r["after"])
            fields = r["fields"]
            self.assertEqual(V["place"](raw, start, fields), target)
            for i, (off, k, add, dest) in enumerate(fields):
                moved = fields.copy()
                moved[i] = [off, k, add, dest+8]
                self.assertNotEqual(V["place"](raw, start, moved), target)
            jumps = r["jumps"]
            self.assertEqual(len(jumps), count)
            actual = self.read(table, 4*count)
            self.assertEqual(V["jump_table"](start-table, jumps, size), actual)
            for i in range(count):
                changed = jumps.copy()
                changed[i] ^= 1
                self.assertNotEqual(V["jump_table"](start-table, changed, size), actual)
            with self.assertRaises(ValueError):
                V["jump_table"](start-table, [size], size)
            if start == V["DISPLAY"]:
                other = dict(zip(*reversed(self.report["pointers"]), strict=True))
                wrong = [[o, k, a, other.get(d, d)] for o, k, a, d in fields]
                self.assertEqual(sum(x != y for x, y in zip(fields, wrong)), 64)
                self.assertNotEqual(V["place"](raw, start, wrong), target)
