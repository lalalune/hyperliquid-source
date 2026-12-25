"""Keep the vector-pair registry on unplaced compiler sections."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry

PACKET = ROOT / "research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/vector-pairs"


class VectorPairs(unittest.TestCase):
    def test_unplaced_buffers(self):
        records = json.loads((PACKET / "records.json").read_bytes())["records"]
        archive = (PACKET / "bodies.bin").read_bytes()
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        rows = {w["start"]: w for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-vector-pair-")}
        self.assertEqual(sorted(rows), [r["start"] for r in records])
        self.assertEqual((len(rows), len(archive)), (14, 481))
        total = raw = nonfield = ambiguous = 0
        for i, r in enumerate(records):
            s, e = r["start"], r["end"]
            w = rows[s]
            # The later relocation packets retain this packet's compiler record.
            while "prior_candidate" in w and ROOT / w["evidence"] != PACKET / "records.json":
                prior = w["prior_candidate"]
                for field in ("id", "start", "end", "target", "target_body_sha256"):
                    self.assertEqual(w[field], prior[field])
                w = prior
            self.assertEqual(w["end"], e)
            self.assertEqual(w["relocations"], {"path": w["evidence"], "pointer": ["records", i, "relocations"]})
            self.assertEqual(ROOT / w["evidence"], PACKET / "records.json")
            self.assertEqual(ROOT / w["source"]["path"], PACKET / "bodies.bin")
            off = w["source"]["offset"]
            self.assertEqual(off, r["source_offset"])
            src = archive[off:off+e-s]
            dst = node[s-4096:e-4096]
            self.assertEqual(hashlib.sha256(src).hexdigest(), w["source"]["body_sha256"])
            self.assertEqual(hashlib.sha256(dst).hexdigest(), w["target_body_sha256"])
            rel = r["relocations"]
            self.assertEqual(len(rel), 2)
            result = compare(src, dst, rel)
            self.assertEqual(result, r["comparison"])
            self.assertTrue(result["relocation_qualified"])
            self.assertFalse(result["raw_equal"])
            for field, opcode in zip(rel, (b"\xff\x15", b"\xff\x25")):
                k = field["offset"]
                self.assertEqual(src[k-2:k+4], opcode + bytes(4))
                self.assertEqual(field["symbol"], "_rjem_sdallocx")
                self.assertEqual(s+k+4+struct.unpack_from("<i", dst, k)[0], 0x64df4a0)
                bad = bytearray(dst)
                bad[k] ^= 1
                self.assertTrue(compare(src, bad, rel)["relocation_qualified"])
                self.assertNotEqual(s+k+4+struct.unpack_from("<i", bad, k)[0], 0x64df4a0)
            total += e-s
            raw += result["raw_equal_bytes"]
            nonfield += result["equal_non_relocation_bytes"]
            ambiguous += len(r["symbols"]) > 1
        self.assertEqual((total, raw, nonfield, ambiguous), (754, 650, 642, 3))
