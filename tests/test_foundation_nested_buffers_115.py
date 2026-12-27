"""Replay the unlinked nested buffer evidence without requiring a Rust toolchain."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

PACKET = ROOT / "research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/nested-buffers"


class NestedBuffers(unittest.TestCase):
    def test_layout_and_edges(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        archive = (PACKET / "bodies.bin").read_bytes()
        report = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(hashlib.sha256(node).hexdigest(), report["target_sha256"])
        existing = {0x5947070, 0x594a010, 0x594ac40, 0x594b2c0, 0x594c490}
        starts = {r["start"] for r in report["records"]}
        entries = [w for w in load_registry(ROOT)["windows"]
                   if w["target"] == "node115" and w["start"] in starts]
        self.assertEqual(len(entries), 10)
        rows = {w["start"]: w for w in entries}
        self.assertEqual(sorted(rows), [r["start"] for r in report["records"]])
        self.assertEqual((len(rows), len(archive)), (10, 578))
        shapes = Counter()
        bodies = {}
        total = raw = branches = 0
        new = new_raw = 0
        for i, r in enumerate(report["records"]):
            s, end = r["start"], r["end"]
            w = rows[s]
            orig = unfilled(w, DEPENDENCY_WAVES)  # the row before the RE-002-i1139x dependency fill waves
            while isinstance(orig.get("prior_candidate"), dict) and "RE-001-i3906-foundation-relocations-wave4" in str(orig.get("evidence", "")):
                orig = orig["prior_candidate"]
            self.assertEqual(w["end"], end)
            off = r["source_offset"]
            if s in existing:
                self.assertEqual(w["id"], f"node115-foundation-drop-layouts-{s:x}")
                peer = (ROOT / orig["source"]["path"]).read_bytes()
                at = orig["source"]["offset"]
                self.assertEqual(archive[off:off+end-s], peer[at:at+end-s])
            else:
                self.assertEqual(w["id"], f"node115-nested-buffer-{s:x}")
                self.assertEqual(ROOT / orig["source"]["path"], PACKET / "bodies.bin")
                self.assertEqual(ROOT / orig["evidence"], PACKET / "records.json")
                self.assertEqual(orig["relocations"], {"path": orig["evidence"], "pointer": ["records", i, "relocations"]})
                self.assertEqual(orig["source"]["offset"], off)
                new += end - s
                new_raw += r["comparison"]["raw_equal_bytes"]
            src = archive[off:off+end-s]
            dst = node[s-4096:end-4096]
            self.assertEqual(hashlib.sha256(src).hexdigest(), orig["source"]["body_sha256"])
            self.assertEqual(hashlib.sha256(dst).hexdigest(), w["target_body_sha256"])
            rel = r["relocations"]
            result = compare(src, dst, rel)
            self.assertTrue(result["relocation_qualified"])
            self.assertFalse(result["raw_equal"])
            self.assertEqual(result, r["comparison"])
            raw += result["raw_equal_bytes"]
            total += len(dst)
            outer = len(src) == 149
            extra = 9 if outer else 0
            a = struct.unpack_from("<I", src, 7+extra)[0]-136
            self.assertIn(a, (48, 56))
            b = 336 if a == 48 else 352
            shapes[a, outer] += 1
            self.assertEqual(bodies.setdefault((a, outer), src), src)
            expected = [(0, 147)] if outer else []
            expected += [(a+136, 35+extra), (a, 66+extra), (a+40, 66+extra),
                         (b+136, 97+extra), (b, 138+extra), (b+40, 138+extra)]
            self.assertEqual([(g["field"], g["skip"]) for g in r["guards"]], expected)
            for g in r["guards"]:
                k = g["operand"]
                fmt = "<i" if k - g["branch"] == 2 else "<b"
                self.assertEqual(k+struct.calcsize(fmt)+struct.unpack_from(fmt, dst, k)[0], g["skip"])
                bad = bytearray(dst)
                bad[k] ^= 1
                self.assertFalse(compare(src, bad, rel)["relocation_qualified"])
                branches += 1
            self.assertEqual([x["offset"] for x in rel], [extra+x for x in (31, 62, 93, 134)])
            for j, field in enumerate(rel):
                k = field["offset"]
                self.assertEqual((field["symbol"], field["kind"], field["addend"], field["width"]),
                                 ("_rjem_sdallocx", 9, -4, 4))
                self.assertEqual(src[k-2:k+4], (b"\xff\x25" if j == 3 else b"\xff\x15")+bytes(4))
                self.assertEqual(s+k+4+struct.unpack_from("<i", dst, k)[0], 0x64df4a0)
                bad = bytearray(dst)
                bad[k] ^= 1
                self.assertTrue(compare(src, bad, rel)["relocation_qualified"])
                self.assertNotEqual(s+k+4+struct.unpack_from("<i", bad, k)[0], 0x64df4a0)
        self.assertEqual((new, new_raw), (709, 649))
        self.assertEqual((total, raw, branches), (1418, 1298, 62))
        self.assertEqual(shapes, {(48, False): 4, (56, False): 4, (48, True): 1, (56, True): 1})
        for a in (48, 56):
            self.assertEqual(bodies[a, True][10:], bodies[a, False][1:])
        self.assertEqual({c["callee_sha256"] for c in report["controls"]},
                         {hashlib.sha256(bodies[a, False]).hexdigest() for a in (48, 56)})
