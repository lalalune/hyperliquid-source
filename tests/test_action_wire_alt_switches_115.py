"""RE-011-i3912-action-wire-alt-switches: switch tables of the alt-action serializer and deserializer builds."""
import glob
import hashlib
import json
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3912-action-wire-alt-switches"
NODE = ROOT / "artifacts/node/115/hl-node"
REPORT = "research/work-items/RE-011-i3912-action-wire-alt-switches/records.json"


def loads(data):
    phoff, = struct.unpack_from("<Q", data, 0x20)
    size, count = struct.unpack_from("<HH", data, 0x36)
    out = []
    for k in range(count):
        typ, _, off, va, _, filesz = struct.unpack_from("<IIQQQQ", data, phoff + k * size)
        if typ == 1:
            out.append((va, va + filesz, off))
    return out


class ActionWireAltSwitches(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        cls.data = (PACKET / "linked.bin").read_bytes()
        cls.node = NODE.read_bytes()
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
        self.assertEqual(m["cells"] * 4, len(self.data))
        self.assertEqual(hashlib.sha256(self.node).hexdigest(), self.report["target_sha256"])

    def test_cells_land_in_consumer(self):
        off = 0
        for r in self.report["sections"]:
            a, n = int(r["va"], 16), r["size"]
            f, end = int(r["consumer"], 16), int(r["consumer"], 16) + r["length"]
            body = self.data[off:off + n]
            off += n
            self.assertEqual(self.read(a, n), body, r["va"])
            self.assertNotEqual(self.read(a - 4, n), body, r["va"])
            self.assertNotEqual(self.read(a + 4, n), body, r["va"])
            bases = sorted({b for _, b, _ in r["refs"]})
            self.assertEqual(bases[0], 0)
            base = a
            for i in range(0, n, 4):
                if i in bases:
                    base = a + i
                dest = base + struct.unpack_from("<i", body, i)[0]
                self.assertTrue(f <= dest < end, (r["va"], i))
            for offset, b, code in r["refs"]:
                insn = bytes.fromhex(code)
                at = f + offset
                self.assertEqual(self.read(at, len(insn)), insn)
                disp = struct.unpack_from("<i", insn, len(insn) - 4)[0]
                self.assertEqual(at + len(insn) + disp, a + b)

    def test_registry_rows(self):
        mine = []
        for path in sorted(glob.glob(str(ROOT / "research/data-windows/*.json"))):
            for row in json.loads(Path(path).read_text(encoding='utf-8')).get("data_windows", []):
                if row.get("evidence") == REPORT:
                    mine.append((Path(path).name, row))
        self.assertEqual(len(mine), len(self.report["sections"]))
        by_va = {int(r["va"], 16): r for r in self.report["sections"]}
        for name, row in mine:
            r = by_va[row["address"]]
            self.assertTrue(name.endswith("-aw-alt-switch.json"), name)
            self.assertEqual((row["size"], row["component"], row.get("dependency")),
                             (r["size"], r["component"], r["dependency"]))
            body = self.read(row["address"], row["size"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), row["target_body_sha256"])


if __name__ == "__main__":
    unittest.main()
