"""Replay the twelve helper placements without importing the compiler probe."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import eh_frame_records

HERE = ROOT / "research/work-items/RE-005-i3912-trailing-helpers"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZES = {0x1680E60: 18, 0x1681DA0: 25, 0x1681E40: 25, 0x43BD550: 233,
         0x43BD910: 142, 0x4598B80: 977, 0x46708B0: 552, 0x46EF430: 321,
         0x4713BA0: 520, 0x4719120: 330, 0x471BA50: 784, 0x5C54800: 121}


class TrailingHelpers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.doc = json.loads((HERE / "comparison.json").read_text(encoding='utf-8'))
        cls.rows = cls.doc["records"]
        cls.raw = (HERE / "object.bin").read_bytes()
        cls.local = (HERE / "local.bin").read_bytes()
        cls.placed = (HERE / "placed.bin").read_bytes()
        cls.bindings = cls.doc["witnesses"]["bindings"]
        ph, sh = struct.unpack_from("<QQ", data, 32)
        ps, pn, ss, sn = struct.unpack_from("<HHHH", data, 54)
        cls.segments = []
        for i in range(pn):
            t, _, p, v, _, size = struct.unpack_from("<IIQQQQ", data, ph + ps*i)
            if t == 1:
                cls.segments.append((v, v + size, p))
        cls.relative = {}
        for i in range(sn):
            _, t, _, _, p, size, _, _, _, width = struct.unpack_from("<IIQQQQIIQQ", data, sh + ss*i)
            if t == 4 and width == 24:
                for dst, kind, addend in struct.iter_unpack("<QQq", memoryview(data)[p:p+size]):
                    if kind == 8:
                        cls.relative[dst] = addend

    def read(self, address, size):
        p, = [a + address - lo for lo, hi, a in self.segments
              if lo <= address and address + size <= hi]
        return self.node[p:p+size]

    def test_digest_extents_and_unwind(self):
        self.assertEqual(sha256(self.node).hexdigest(), SHA)
        self.assertEqual(self.doc["target_sha256"], SHA)
        frames = {r["start"]: r for r in eh_frame_records(self.node)[1] if r["start"] in SIZES}
        self.assertEqual({r["start"]: r["target_frame"] for r in self.rows}, frames)
        self.assertEqual({k: f["end"] - k for k, f in frames.items()}, SIZES)
        for r in self.rows:
            if r["start"] != 0x5C54800:
                self.assertEqual(r["source_unwind"], r["target_unwind"])
                continue
            lsda = self.read(r["target_frame"]["lsda"], 24)
            self.assertEqual(lsda.hex(), r["source_exception"]["lsda"])
            self.assertEqual(lsda[5:17], bytes([78, 16, 96, 0, 99, 8, 115, 1, 107, 14, 0, 0]))
            for frame in ("source_exception", "target_exception"):
                self.assertEqual(r[frame]["lsda"], lsda.hex())

    def test_disjoint_destinations_and_literal_bytes(self):
        xrefs = self.doc["witnesses"]["xrefs"]
        self.assertEqual(set(self.bindings) - set(xrefs), {"add_message", "sub_message"})
        self.assertEqual(len(xrefs), 35)
        for role, binding in self.bindings.items():
            dst, addr = (int(binding[k], 16) for k in ("destination", "resolved"))
            resolved = dst if "line" in binding else self.relative.get(dst, dst)
            self.assertEqual(resolved, addr)
            if role in xrefs:
                x = xrefs[role]
                site = int(x["site"], 16)
                insn = bytes.fromhex(x["bytes"])
                self.assertTrue(all(site + len(insn) <= va or site >= va+n for va, n in SIZES.items()))
                self.assertEqual(self.read(site, len(insn)), insn)
                self.assertEqual(site + len(insn) + struct.unpack("<i", insn[-4:])[0], dst)
            if "data_hex" in binding:
                payload = bytes.fromhex(binding["data_hex"])
                self.assertEqual(self.read(addr, len(payload)), payload)
                if role not in xrefs:
                    self.assertEqual(self.node.count(payload), 1)
            if "line" in binding:
                n, line, col = struct.unpack("<QII", self.read(addr + 8, 16))
                self.assertEqual((line, col), (binding["line"], binding["column"]))
                self.assertEqual(sha256(self.read(self.relative[addr], n)).hexdigest(),
                                 binding["path_sha256"])
        for r in self.rows:
            self.assertEqual(int(self.bindings[r["role"]]["resolved"], 16), r["start"])

    def test_complete_elf_fields_and_negative_controls(self):
        counts = Counter()
        cursor = fixed = raw_equal = 0
        for r in self.rows:
            va, fields = r["start"], r["relocations"]
            n = SIZES[va]
            self.assertEqual(r["offset"], cursor)
            raw, local, placed = [s[cursor:cursor+n] for s in (self.raw, self.local, self.placed)]
            target = self.read(va, n)
            cursor += n
            self.assertEqual(compare(raw, target, fields), r["comparison"])
            self.assertEqual(compare(local, target, fields), r["linked_comparison"])
            fixed += r["comparison"]["equal_non_relocation_bytes"]
            raw_equal += r["comparison"]["raw_equal_bytes"]
            out = bytearray(raw)
            for f, p in zip(fields, r["placements"], strict=True):
                k = f["offset"]
                counts[f["kind"]] += 1
                self.assertEqual((p["offset"], f["width"], f["addend"]), (k, 4, -4))
                self.assertEqual(out[k:k+4], bytes(4))
                address = int(self.bindings[p["role"]]["destination"], 16)
                self.assertEqual(address, p["destination"])
                struct.pack_into("<i", out, k, address - (va + k + 4))
                bad = bytearray(placed)
                bad[k] ^= 1
                self.assertNotEqual(bad, target)
            self.assertEqual(out, placed)
            self.assertEqual(placed, target)
            bad = bytearray(raw)
            bad[0] ^= 1
            self.assertFalse(compare(bad, target, fields)["relocation_qualified"])
        self.assertEqual(counts, {2: 19, 4: 36, 9: 32})
        self.assertEqual((cursor, raw_equal, fixed), (4048, 3709, 3700))
        self.assertEqual((len(self.raw), len(self.local), len(self.placed)), (4048,)*3)

    def test_first_probe_controls_and_profile_limits(self):
        prior = {r["role"]: r["earlier_probe"] for r in self.rows if "earlier_probe" in r}
        self.assertEqual(len(prior), 11)
        self.assertEqual(prior["escape"]["non_relocation_differences"],
                         [31, 32, 33, 34, 35, 36, 37, 38, 39, 72, 74, 75, 77])
        old = {r["role"]: prior[r["role"]]["length"] for r in self.rows
               if r["role"] in prior and prior[r["role"]]["length"] != SIZES[r["start"]]}
        self.assertEqual(old, {"end": 323, "key": 494, "reserve": 127,
                               "tagged": 781, "variant": 936, "digits": 352})
        links = self.doc["profiles"]
        changed = Counter(p["role"] for p in links["cross_profile"]
                          if p["local_length"] != p["selected_length"])
        self.assertEqual(changed, {"key": 1, "reserve": 5})
        self.assertEqual((links["shared_links"], len(links["cross_profile"])), (32, 11))


if __name__ == "__main__":
    unittest.main()
