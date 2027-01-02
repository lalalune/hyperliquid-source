"""Offline tests for promoting RE-009 storage raw-equal-wave1..5 (30 windows, 19,558 B)."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]


class TestAgyStorageRawEqualPromoteW1To5(unittest.TestCase):
    def test_all_30_windows_promoted_and_pinned(self):
        bw = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        by_va = {w["start"]: w for w in bw.get("windows", [])}
        for sh in bw["shards"]:
            p = ROOT / sh
            if p.exists():
                for w in json.loads(p.read_text(encoding='utf-8')).get("windows", []):
                    by_va[w["start"]] = w

        seen = set()
        total_bytes = 0
        for i in range(1, 6):
            base = f"research/work-items/RE-009-node115-storage-4of4-dec24-raw-equal-wave{i}"
            rec_rel = f"{base}/records.json"
            bin_rel = f"{base}/placed.bin"
            for rel in (rec_rel, bin_rel):
                self.assertEqual(
                    bw["evidence_sha256"][rel],
                    hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(),
                    rel,
                )
            recs = json.loads((ROOT / rec_rel).read_text(encoding='utf-8'))
            blob = (ROOT / bin_rel).read_bytes()
            off = 0
            for r in recs:
                va = int(str(r["start"]), 0)
                sz = r["bytes"]
                self.assertNotIn(va, seen)
                seen.add(va)
                w = by_va[va]
                self.assertEqual(w["component"], "storage")
                self.assertNotIn("dependency", w)
                self.assertIsNone(w["relocations"])
                self.assertEqual(w["source"]["path"], bin_rel)
                self.assertEqual(w["source"]["offset"], off)
                self.assertEqual(w["source"]["length"], sz)
                chunk = blob[off:off + sz]
                h = hashlib.sha256(chunk).hexdigest()
                self.assertEqual(w["source"]["body_sha256"], h)
                self.assertEqual(w["target_body_sha256"], h)
                self.assertEqual(w["evidence"], rec_rel)
                off += sz
                total_bytes += sz
            self.assertEqual(off, len(blob))
        self.assertEqual(len(seen), 30)
        self.assertEqual(total_bytes, 19558)

    @unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 binary required")
    def test_placed_bytes_equal_node115_and_byte_progress_compare(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress

        hl = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        e_shoff, = struct.unpack_from("<Q", hl, 40)
        e_shent, e_shnum, e_shstr = struct.unpack_from("<HHH", hl, 58)
        shstr_off = struct.unpack_from("<Q", hl, e_shoff + e_shstr * e_shent + 24)[0]
        tva = tfo = 0
        for idx in range(e_shnum):
            o = e_shoff + idx * e_shent
            no, _, _, va, fo, _sz = struct.unpack_from("<IIQQQQ", hl, o)
            if hl[shstr_off + no:hl.index(b"\0", shstr_off + no)] == b".text":
                tva, tfo = va, fo
                break
        self.assertGreater(tva, 0)

        checked = 0
        for i in range(1, 6):
            base = f"research/work-items/RE-009-node115-storage-4of4-dec24-raw-equal-wave{i}"
            recs = json.loads((ROOT / f"{base}/records.json").read_text(encoding='utf-8'))
            blob = (ROOT / f"{base}/placed.bin").read_bytes()
            off = 0
            for r in recs:
                va = int(str(r["start"]), 0)
                sz = r["bytes"]
                src = blob[off:off + sz]
                tgt = hl[tfo + (va - tva):tfo + (va - tva) + sz]
                res = byte_progress.compare(src, tgt, [])
                self.assertTrue(res["raw_equal"], hex(va))
                self.assertEqual(res["raw_equal_bytes"], sz)
                self.assertEqual(res["relocation_bytes"], 0)
                off += sz
                checked += 1
        self.assertEqual(checked, 30)


if __name__ == "__main__":
    unittest.main()
