"""Offline unit tests for RE-009-node115-agy-storage-relocation-fields (pure stdlib)."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-agy-storage-relocation-fields"


class TestAgyStorageRelocationFields115(unittest.TestCase):
    def test_manifest_covers_packet(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-agy-storage-relocation-fields/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'placed.bin', 'pre_promotion.json', 'prior-copies.json', 'prior_exact_copy_inputs.json', 'records.json', 'verify.py'])
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})

    def test_all_storage_fp_windows_raw_equal_in_registry(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress

        reg = byte_progress.load_registry(ROOT, "research/byte-windows.json")
        for rel in (
            "research/work-items/RE-009-node115-agy-storage-relocation-fields/placed.bin",
            "research/work-items/RE-009-node115-agy-storage-relocation-fields/records.json",
        ):
            self.assertEqual(reg["evidence_sha256"][rel], hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(), rel)

        ws = reg["windows"]
        spans = sorted((w["start"], w["end"], w["id"]) for w in ws)
        for (a1, b1, id1), (a2, b2, id2) in zip(spans, spans[1:]):
            self.assertLessEqual(b1, a2, f"overlap {id1} vs {id2}")

        st_fp = [w for w in ws if w["component"] == "storage" and "dependency" not in w]
        # 9b47f3206e records the tracker once, under its generic's owner.
        self.assertEqual(len(st_fp), 142 - 12)  # 12 moved to their owners: RE-009-i3910-disputed-owners
        tracker, = [w for w in ws if w["target"] == "node115" and w["start"] == 0x51EB190]
        self.assertEqual((tracker["end"], tracker["component"], tracker["dependency"]),
                         (0x51EB7E9, "storage", "rust-alloc"))
        self.assertIsNone(tracker.get("relocations"))
        self.assertEqual(tracker["source"]["body_sha256"], tracker["target_body_sha256"])
        packet_ids = {row["id"] for row in json.loads((PACKET / "records.json").read_text())["records"]}
        self.assertEqual(len(packet_ids), 77)
        self.assertTrue(packet_ids <= {w["id"] for w in ws})
        for w in ws:
            if w["id"] in packet_ids:
                self.assertIsNone(w.get("relocations"), w["id"])
                self.assertEqual(w["source"]["body_sha256"], w["target_body_sha256"], w["id"])
        for w in st_fp:
            self.assertIsNone(w.get("relocations"), f"{w['id']} still has relocations")
            self.assertEqual(w["source"]["body_sha256"], w["target_body_sha256"], w["id"])

    @unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 binary required")
    def test_verify_self_test_and_byte_progress_compare(self):
        run = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
        self.assertIn("SELF-TEST PASS: 77 windows (82549/82549 B raw-equal, 2026 relocations audited, 7/7 controls rejected)", run.stdout)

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
        blob = (PACKET / "placed.bin").read_bytes()
        recs = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual(len(recs), 77)
        for r in recs:
            src = blob[r["placed_offset"]:r["placed_offset"] + r["size"]]
            tgt = hl[tfo + (r["start"] - tva):tfo + (r["end"] - tva)]
            cmp = byte_progress.compare(src, tgt, [])
            self.assertTrue(cmp["raw_equal"], r["id"])
            self.assertEqual(cmp["relocation_bytes"], 0)


if __name__ == "__main__":
    unittest.main()
