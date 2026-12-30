"""Offline unit tests for RE-009-node115-agy-storage-data-wave3 (pure stdlib)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-agy-storage-data-wave3"
SHARD = "research/data-windows/agy-storage-data-wave3.json"


class TestAgyStorageDataWave3(unittest.TestCase):
    def test_manifest_covers_packet(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-agy-storage-data-wave3/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'compiled.bin', 'records.json', 'verify.py'])
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})

    def test_shard_registered_and_non_overlapping(self):
        reg = json.loads((ROOT / "research/data-windows.json").read_text())
        self.assertIn(SHARD, reg["shards"])
        for rel in (
            "research/work-items/RE-009-node115-agy-storage-data-wave3/compiled.bin",
            "research/work-items/RE-009-node115-agy-storage-data-wave3/records.json",
        ):
            self.assertEqual(reg["evidence_sha256"][rel], hashlib.sha256((ROOT / rel).read_bytes()).hexdigest())
        mine = json.loads((ROOT / SHARD).read_text())["data_windows"]
        self.assertEqual(len(mine), 14)
        self.assertEqual(sum(w["size"] for w in mine), 223)
        for w in mine:
            self.assertEqual(w["component"], "storage")
            self.assertNotIn("dependency", w)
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
        self.assertIn("PASS: 14 .rodata items, 223/223 B exact", run.stdout)


if __name__ == "__main__":
    unittest.main()
