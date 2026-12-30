"""Offline unit tests for RE-009-node115-agy-storage-data-wave4 (pure stdlib)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-agy-storage-data-wave4"
SHARD = "research/data-windows/agy-storage-data-wave4.json"


class TestAgyStorageDataWave4(unittest.TestCase):
    def test_manifest_covers_packet(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-agy-storage-data-wave4/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'compiled.bin', 'harness/probe.rs', 'harness/revm_loc.rs', 'records.json', 'verify.py'])
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})

    def test_shard_registered_and_non_overlapping(self):
        reg = json.loads((ROOT / "research/data-windows.json").read_text())
        self.assertIn(SHARD, reg["shards"])
        for rel in (
            "research/work-items/RE-009-node115-agy-storage-data-wave4/compiled.bin",
            "research/work-items/RE-009-node115-agy-storage-data-wave4/records.json",
        ):
            self.assertEqual(reg["evidence_sha256"][rel], hashlib.sha256((ROOT / rel).read_bytes()).hexdigest())
        mine = json.loads((ROOT / SHARD).read_text())["data_windows"]
        self.assertEqual(len(mine), 31)
        self.assertEqual(sum(w["size"] for w in mine), 630)
        self.assertEqual(sum(1 for w in mine if w["section"] == ".rodata"), 25)
        self.assertEqual(sum(1 for w in mine if w["section"] == ".data.rel.ro"), 6)
        self.assertEqual(sum(1 for w in mine if "dependency" not in w), 22)
        for w in mine:
            self.assertEqual(w["component"], "storage")
            if w["section"] == ".data.rel.ro":
                self.assertIsInstance(w["relocations"], dict)
            else:
                self.assertIsNone(w["relocations"])
            if "dependency" in w:
                self.assertIn(w["dependency"], ("rust-core", "rust-alloc", "vendored-crates"))
        # Verify records.json still tracks all 37 items (1167 B) including 4 all-pointer tables
        recs = json.loads((PACKET / "records.json").read_text())["items"]
        self.assertEqual(len(recs), 37)
        self.assertEqual(sum(r["size"] for r in recs), 1167)
        others = list(reg.get("data_windows", []))
        for sh in reg["shards"]:
            if sh == SHARD:
                continue
            p = ROOT / sh
            if p.exists():
                others.extend(json.loads(p.read_text()).get("data_windows", []))
        for w in mine:
            a, b = w["address"], w["address"] + w["size"]
            for o in others:
                oa, ob = o["address"], o["address"] + o["size"]
                self.assertFalse(a < ob and oa < b, f"overlap {w['id']} with {o['id']}")

    @unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 binary required")
    def test_verify_check_and_controls(self):
        run = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
        self.assertIn("PASS: 37 data items, 1167/1167 B exact, 74 .rela.dyn pointers verified", run.stdout)

    @unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 binary required")
    def test_byte_progress_loads_wave4_data_windows(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress
        comps = json.loads((ROOT / "research/components.json").read_text())["components"]
        cov = byte_progress.load_coverage(ROOT, "research/data-windows.json", comps)
        w4 = [r for r in cov["data_windows"] if r["id"].startswith("node115-agy-storage-data-w4-")]
        self.assertEqual(len(w4), 31)
        self.assertEqual(sum(r["bytes"] for r in w4), 630)
        self.assertTrue(all(r["relocation_qualified"] for r in w4))


if __name__ == "__main__":
    unittest.main()
