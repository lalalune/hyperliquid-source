import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-009-node115-agy-storage-owned-dir-drop"
SHARD = ROOT / "research/byte-windows/agy-storage-owned-dir-drop.json"
TARGET = ROOT / "artifacts/node/115/hl-node"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class AgyStorageOwnedDirDrop115Test(unittest.TestCase):
    def test_manifest_and_pins(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-agy-storage-owned-dir-drop/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness/app.rs', 'harness/base.rs', 'harness/db.rs', 'offline.log', 'records.json', 'verify.py'])
        lines = (PKT / "MANIFEST.sha256").read_text().splitlines()
        self.assertGreaterEqual(len(lines), 8)
        for line in lines:
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        bw = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn("research/byte-windows/agy-storage-owned-dir-drop.json", bw["shards"])
        for rel in (
            "research/work-items/RE-009-node115-agy-storage-owned-dir-drop/bodies.bin",
            "research/work-items/RE-009-node115-agy-storage-owned-dir-drop/records.json",
        ):
            self.assertEqual(bw["evidence_sha256"][rel], hashlib.sha256((ROOT / rel).read_bytes()).hexdigest())

    def test_shard_schema_and_coverage_loader(self) -> None:
        shard = json.loads(SHARD.read_text())
        self.assertEqual(shard["schema_version"], 1)
        self.assertEqual(len(shard["windows"]), 1)
        w = shard["windows"][0]
        self.assertEqual(w["component"], "storage")
        self.assertNotIn("dependency", w)
        self.assertEqual((w["start"], w["end"]), (0x1696780, 0x1696867))
        if TARGET.is_file() and TARGET.stat().st_size > 1 << 20:
            bw = json.loads((ROOT / "research/byte-windows.json").read_text())
            work_dir = ROOT / "work"
            work_dir.mkdir(exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=work_dir, suffix=".json", mode="w", delete=False) as tf:
                mini = {
                    "schema_version": 1,
                    "reviewed_on": bw.get("reviewed_on", "2026-12-24"),
                    "scope": bw.get("scope", "node115"),
                    "targets": bw["targets"],
                    "evidence_sha256": bw["evidence_sha256"],
                    "windows": [],
                    "shards": ["research/byte-windows/agy-storage-owned-dir-drop.json"],
                }
                json.dump(mini, tf)
                tmp_rel = Path(tf.name).relative_to(ROOT).as_posix()
            try:
                comps = json.loads((ROOT / "research/components.json").read_text())["components"]
                cov = byte_progress.load_coverage(ROOT, tmp_rel, comps)
                row = cov["windows"][0]
                self.assertTrue(row["relocation_qualified"])
                self.assertEqual(row["equal_non_relocation_bytes"], row["non_relocation_bytes"])
                self.assertGreaterEqual(row["raw_equal_bytes"], 175)
                if w["evidence"] != "research/work-items/RE-009-node115-agy-storage-owned-dir-drop/records.json":
                    prior = w["prior_candidate"]
                    self.assertEqual(prior["evidence"],
                                     "research/work-items/RE-009-node115-agy-storage-owned-dir-drop/records.json")
                    self.assertEqual((prior["start"], prior["end"], prior["target_body_sha256"]),
                                     (w["start"], w["end"], w["target_body_sha256"]))
            finally:
                (ROOT / tmp_rel).unlink(missing_ok=True)

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_verify_check_offline(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--check"],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("CHECK PASS:", proc.stdout)


if __name__ == "__main__":
    unittest.main()
