"""RE-011-i3912-action-wire-deserializer-literals: literal sections at PC32 references of the RE-010-alt-action-deserializers builds."""
import glob
import hashlib
import json
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3912-action-wire-deserializer-literals"
NODE = ROOT / "artifacts/node/115/hl-node"
REPORT = "research/work-items/RE-011-i3912-action-wire-deserializer-literals/records.json"


def loads(data):
    phoff, = struct.unpack_from("<Q", data, 0x20)
    size, count = struct.unpack_from("<HH", data, 0x36)
    out = []
    for k in range(count):
        typ, _, off, va, _, filesz = struct.unpack_from("<IIQQQQ", data, phoff + k * size)
        if typ == 1:
            out.append((va, va + filesz, off))
    return out


def rows():
    out = []
    for path in sorted(glob.glob(str(ROOT / "research/data-windows/*.json"))):
        shard = json.loads(Path(path).read_text(encoding='utf-8'))
        for row in shard.get("data_windows", []):
            out.append((Path(path).name, row))
    return out


class ActionWireDeserializerLiterals(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        cls.data = (PACKET / "compiled.bin").read_bytes()
        cls.node = NODE.read_bytes()
        cls.rows = rows()
        cls.segments = loads(cls.node)

    def read(self, va, n):
        for start, end, off in self.segments:
            if start <= va and va + n <= end:
                return self.node[off + va - start:off + va - start + n]
        raise AssertionError(hex(va))

    def test_metrics(self):
        m = self.report["metrics"]
        self.assertEqual(m["sections"], len(self.report["sections"]))
        self.assertEqual(m["bytes"], len(self.data))
        self.assertEqual(sum(r["size"] for r in self.report["sections"]), len(self.data))
        self.assertEqual(self.report["target_sha256"],
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")

    def test_bytes_and_references(self):
        off = 0
        for r in self.report["sections"]:
            va, n = int(r["va"], 16), r["size"]
            body = self.data[off:off + n]
            off += n
            self.assertEqual(self.read(va, n), body, r["va"])
            self.assertNotEqual(self.read(va - 1, n), body, r["va"])
            self.assertNotEqual(self.read(va + 1, n), body, r["va"])
            insn = bytes.fromhex(r["raw"])
            at = int(r["instruction"], 16)
            self.assertEqual(self.read(at, len(insn)), insn, r["instruction"])
            field = int(r["consumer"], 16) + r["field"]
            disp = struct.unpack("<i", self.read(field, 4))[0]
            self.assertEqual(at + len(insn), field + 4, r["instruction"])
            self.assertEqual(field + 4 + disp, va + r["symbol_offset"] + r["addend"] + 4, r["va"])

    def test_registry_rows(self):
        mine = [(name, row) for name, row in self.rows if row.get("evidence") == REPORT]
        self.assertEqual(len(mine), len(self.report["sections"]))
        by_va = {int(r["va"], 16): r for r in self.report["sections"]}
        for name, row in mine:
            r = by_va[row["address"]]
            self.assertEqual(row["size"], r["size"])
            self.assertEqual(row["component"], r["component"])
            self.assertEqual(row.get("dependency"), r["dependency"])
            self.assertTrue(name.endswith("-aw-de-literal.json"), name)
            body = self.read(row["address"], row["size"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), row["target_body_sha256"])

    def test_no_overlap_with_other_data_windows(self):
        spans = sorted((row["address"], row["address"] + row["size"], row["id"])
                       for _, row in self.rows if row.get("section") == ".rodata")
        for (a, b, i), (c, d, j) in zip(spans, spans[1:]):
            if "aw-de-literal" in i or "aw-de-literal" in j:
                self.assertLessEqual(b, c, (i, j))


if __name__ == "__main__":
    unittest.main()
