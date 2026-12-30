"""Tests for RE-008-node115-agy-staking-batch1 (0x3c322c0 Proposal & 0x25d9810 StakingLink)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-agy-staking-batch1"
SHARD = ROOT / "research/byte-windows/agy-staking-batch1.json"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PINNED_IDS = {
    "node115-agy-staking-proposal-rmp-owned-3c322c0": (0x3C322C0, 0x3C32753, 1171, 20),
    "node115-agy-staking-link-rmp-owned-25d9810": (0x25D9810, 0x25D9CF0, 1248, 17),
}


class TestAgyStakingBatch1115(unittest.TestCase):
    def test_manifest_and_lockfile(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-agy-staking-batch1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/hex-writer/Cargo.toml', 'harness/hex-writer/src/lib.rs', 'harness/src/l1_map.rs', 'harness/src/main.rs', 'records.json', 'unlinked.bin', 'verify.py'])
        manifest = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        entries = [line.strip().split("  ", 1) for line in manifest.read_text().splitlines() if line.strip()]
        self.assertGreaterEqual(len(entries), 10)
        for expected_hash, rel in entries:
            data = (PACKET / rel).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), expected_hash, rel)
        lock_txt = (PACKET / "harness/Cargo.lock").read_text()
        self.assertNotIn("registry+", lock_txt)

    def test_verify_script_check_mode(self) -> None:
        r = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--check"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + "\n" + r.stderr)
        self.assertIn("PASS: 2 FDEs / 2419 B raw-equal", r.stdout)

    def test_registered_shard_and_byte_progress(self) -> None:
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress

        bw = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn("research/byte-windows/agy-staking-batch1.json", bw["shards"])
        shard_doc = json.loads(SHARD.read_text())
        self.assertEqual(shard_doc["schema_version"], 1)
        by_id = {w["id"]: w for w in shard_doc["windows"]}
        self.assertEqual(set(by_id), set(PINNED_IDS))
        for wid, (start, end, size, _nrel) in PINNED_IDS.items():
            w = by_id[wid]
            self.assertEqual(w["component"], "staking")
            self.assertNotIn("dependency", w)
            self.assertEqual((w["start"], w["end"]), (start, end))
            self.assertIsNone(w["relocations"])
            self.assertEqual(w["source"]["length"], size)

        # Verify through byte_progress.compare and load_registry on pinned subset
        reg = byte_progress.load_registry(ROOT)
        reg_by_id = {w["id"]: w for w in reg["windows"] if w["id"] in PINNED_IDS}
        self.assertEqual(set(reg_by_id), set(PINNED_IDS))
        raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        text_sec = next(s for s in byte_progress.sections(raw) if s["name"] == ".text")
        bodies = (PACKET / "bodies.bin").read_bytes()
        for wid, (start, _end, size, _nrel) in PINNED_IDS.items():
            w = reg_by_id[wid]
            sb = bodies[w["source"]["offset"] : w["source"]["offset"] + size]
            fo = text_sec["offset"] + start - text_sec["address"]
            tb = raw[fo : fo + size]
            res = byte_progress.compare(sb, tb, [])
            self.assertTrue(res["raw_equal"], wid)
            self.assertEqual(res["bytes"], size)
        # Also verify compact single-line byte-windows.json and evidence pins
        bw_raw = (ROOT / "research/byte-windows.json").read_text()
        self.assertEqual(len(bw_raw.splitlines()), 1)
        for rel in [
            "research/byte-windows/agy-staking-batch1.json",
            "research/work-items/RE-008-node115-agy-staking-batch1/bodies.bin",
            "research/work-items/RE-008-node115-agy-staking-batch1/unlinked.bin",
            "research/work-items/RE-008-node115-agy-staking-batch1/records.json",
        ]:
            self.assertEqual(bw["evidence_sha256"].get(rel), hashlib.sha256((ROOT / rel).read_bytes()).hexdigest())

    def test_records_unwind_and_target_sha(self) -> None:
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["target_sha256"], TARGET_SHA256)
        self.assertEqual(len(rec["records"]), 2)
        for r in rec["records"]:
            self.assertEqual(r["unwind_verdict"], "equal")
            self.assertEqual(r["fixed_bytes_equal"], r["fixed_bytes_total"])


if __name__ == "__main__":
    unittest.main()
