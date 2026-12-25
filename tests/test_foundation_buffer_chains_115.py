"""Verify complete unplaced drop chains, including the branch past each deallocation."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry

PACKET = ROOT / "research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/vector-branches"


class BufferChains(unittest.TestCase):
    def test_fields_and_skip_edges(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        rows = {w["start"]: w for w in load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-buffer-chain-")}
        self.assertEqual(sorted(rows), [r["start"] for r in report["records"]])
        self.assertEqual((len(rows), len(archive)), (17, 685))
        total = raw = fields = signed = 0
        for i, r in enumerate(report["records"]):
            s, end = r["start"], r["end"]
            w = rows[s]
            # The later relocation packets retain this packet's compiler record.
            while "prior_candidate" in w and ROOT / w["evidence"] != PACKET / "records.json":
                prior = w["prior_candidate"]
                for field in ("id", "start", "end", "target", "target_body_sha256"):
                    self.assertEqual(w[field], prior[field])
                w = prior
            self.assertEqual(w["end"], end)
            self.assertEqual(ROOT / w["evidence"], PACKET / "records.json")
            self.assertEqual(w["relocations"], {"path": w["evidence"], "pointer": ["records", i, "relocations"]})
            self.assertEqual(ROOT / w["source"]["path"], PACKET / "bodies.bin")
            off = w["source"]["offset"]
            self.assertEqual(off, r["source_offset"])
            src = archive[off:off+end-s]
            dst = node[s-4096:end-4096]
            self.assertEqual(hashlib.sha256(src).hexdigest(), w["source"]["body_sha256"])
            self.assertEqual(hashlib.sha256(dst).hexdigest(), w["target_body_sha256"])
            rel = r["relocations"]
            result = compare(src, dst, rel)
            self.assertEqual(result, r["comparison"])
            self.assertTrue(result["relocation_qualified"])
            self.assertFalse(result["raw_equal"])
            for j, (field, guard) in enumerate(zip(rel, r["guards"], strict=True)):
                k, branch = field["offset"], guard["branch"]
                last = j == len(rel)-1
                opcode = b"\xff\x25" if last else b"\xff\x15"
                self.assertEqual(src[k-2:k+4], opcode + bytes(4))
                self.assertEqual((field["symbol"], field["kind"], field["addend"], field["width"]),
                                 ("_rjem_sdallocx", 9, -4, 4))
                self.assertEqual(s+k+4+struct.unpack_from("<i", dst, k)[0], 0x64df4a0)
                self.assertEqual(guard["pointer"], guard["capacity"]+8)
                self.assertEqual(guard["skip"], k+4)
                self.assertEqual(branch+2+struct.unpack_from("<b", dst, branch+1)[0], k+4)
                optional = s == 0x22fe8a0 and last
                self.assertEqual(dst[branch], 0x7e if optional else 0x74)
                signed += optional
                bad = bytearray(dst)
                bad[branch+1] ^= 1
                self.assertFalse(compare(src, bad, rel)["relocation_qualified"])
                bad = bytearray(dst)
                bad[k] ^= 1
                self.assertTrue(compare(src, bad, rel)["relocation_qualified"])
                self.assertNotEqual(s+k+4+struct.unpack_from("<i", bad, k)[0], 0x64df4a0)
            self.assertEqual(dst[k+4:], b"\x5b\xc3")
            fields += len(rel)
            total += end-s
            raw += result["raw_equal_bytes"]
        self.assertEqual((total, raw, fields, signed), (1666, 1405, 68, 1))
