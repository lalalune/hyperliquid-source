"""Independent target and corruption checks for the AbciStateDe JSON visitor evidence."""
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-state-json-visitors"
OLD = ROOT / "research/work-items/RE-009-node115-abci-json-restore"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uw
from byte_progress import compare, compare_data, digest, loads_evidence


class StateJsonVisitors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw = (ROOT / uw.TARGET).read_bytes()
        if digest(raw) != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
            raise ValueError("wrong target")
        cls.t = uw.Image(raw, uw.TARGET_NAMES)
        cls.census = loads_evidence((PACKET / "census.json").read_bytes())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()

    def test_complete_visitor_extents_and_unwind(self):
        self.assertEqual(len(self.bodies), 4357)
        expected = [(0x1F3D760, 2115, 1823, 1815, 34), (0x404C260, 2242, 1942, 1934, 35)]
        for row, (v, size, equal, fixed, sites) in zip(self.census["records"], expected, strict=True):
            self.assertEqual((row["start"], row["end"]), (v, self.t.fdes[v]["end"]))
            k = row["source_offset"]
            source = self.bodies[k:k+size]
            native = self.t.body(v, size)
            self.assertEqual((digest(source), digest(native)), (row["source_body_sha256"], row["target_body_sha256"]))
            result = compare(source, native, row["relocations"])
            self.assertEqual(result, row["comparison"])
            self.assertTrue(result["relocation_qualified"])
            self.assertEqual((result["raw_equal_bytes"], result["non_relocation_bytes"]), (equal, fixed))
            frame = json.loads(json.dumps(self.t.frame(v), default=bytes.hex, sort_keys=True))
            self.assertEqual(uw.differences(frame, row["compiler"]["frame"]), [])
            self.assertEqual(len(frame["sites"]), sites)

    def test_real_displacements_and_redirect(self):
        for row in self.census["records"]:
            start = row["start"]
            native = self.t.body(start, row["end"] - start)
            for field, va in zip(row["relocations"], row["compiler"]["destinations"], strict=True):
                k = field["offset"]
                self.assertEqual((field["width"], field["addend"]), (4, -4))
                self.assertIn(field["kind"], (2, 4, 9))
                self.assertEqual(start + k + 4 + struct.unpack_from("<i", native, k)[0], va)
        source = self.bodies[:2115]
        bad = bytearray(self.t.body(0x1F3D760, 2115))
        rows = self.census["records"][0]["relocations"]
        # A relocation mask alone would accept a redirected map child.
        bad[0x277] ^= 1
        self.assertTrue(compare(source, bad, rows)["relocation_qualified"])
        self.assertNotEqual(0x1F3D760 + 0x27b + struct.unpack_from("<i", bad, 0x277)[0], 0x1F2BD40)
        bad[0x64f] ^= 1
        self.assertFalse(compare(source, bad, rows)["relocation_qualified"])

    def test_previous_extent_and_new_allocation_edges(self):
        prior = (OLD / "bodies.bin").read_bytes()[368:]
        self.assertEqual((len(prior), digest(prior)), (2112, self.census["control"]["sha256"]))
        with self.assertRaises(ValueError):
            compare(prior, self.t.body(0x1F3D760, 2115), [])
        self.assertEqual(prior[0x6bb], 0xeb)
        for k, n, dest in [(0x2b4, 6, 0x63e), (0x3c3, 6, 0x629), (0x64e, 5, 0x72a)]:
            self.assertEqual(k + n + struct.unpack_from("<i", self.bodies, k+n-4)[0], dest)

    def test_only_literal_objects_are_registered(self):
        shard = ROOT / "research/data-windows/abci-state-json-visitors.json"
        windows = loads_evidence(shard.read_bytes())["data_windows"]
        self.assertEqual([(r["address"], r["size"], r["source"]["offset"]) for r in windows],
                         [(0x5D2AE8, 33, 16), (0x7C26C4, 33, 65)])
        self.assertTrue(all(r["section"] == ".rodata" and r["relocations"] is None for r in windows))
        self.assertEqual(len(self.census["data_records"]), 4)

    def test_slices_bind_distinct_identical_strings(self):
        data = (PACKET / "data.bin").read_bytes()
        self.assertEqual(len(data), 98)
        sec = self.t.secs[".rela.dyn"]
        rel = self.t.data[sec["offset"]:sec["offset"]+sec["size"]]
        dyn = {v: (info & 0xffffffff, a) for v, info, a in struct.iter_unpack("<QQq", rel)}
        for i, (slot, literal) in enumerate(((0x6420348, 0x5D2AE8), (0x647B670, 0x7C26C4))):
            a, b = self.census["data_records"][2*i:2*i+2]
            self.assertEqual((a["address"], b["address"], dyn[slot]), (slot, literal, (8, literal)))
            start = i * 49
            self.assertEqual(data[start:start+49], struct.pack("<QQ", 0, 33) + b"struct AbciStateDe with 1 element")
            for row in (a, b):
                x = self.t._offset(row["section"], row["address"])
                body = self.t.data[x:x+row["size"]]
                y = row["source_offset"]
                self.assertEqual(data[y:y+len(body)], body)
                self.assertEqual(compare_data(body, body, row["relocations"], dyn, row["address"]), row["comparison"])
            with self.assertRaises(ValueError):
                compare_data(bytes(16), bytes(16), [dict(a["relocations"][0], addend=literal+1)], dyn, slot)


if __name__ == "__main__":
    unittest.main()
