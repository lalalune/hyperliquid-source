"""Offline tests for RE-010-i3919-exchange-spot-deploy-user-genesis-115 (0x2c55a20, 0x55c8fe0, 0x55c9dd0)."""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3919-exchange-spot-deploy-user-genesis-115"
SHARD = ROOT / "research/byte-windows/re-010-i3919-exchange-spot-deploy-user-genesis-115.json"
NODE = ROOT / "artifacts/node/115/hl-node"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestExchangeSpotDeployUserGenesis115(unittest.TestCase):
    def test_shard_registry_and_gates(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        shard_rel = str(SHARD.relative_to(ROOT))
        self.assertIn(shard_rel, reg["shards"])
        pinned = reg["evidence_sha256"]
        for rel in (
            shard_rel,
            "research/work-items/RE-010-i3919-exchange-spot-deploy-user-genesis-115/bodies.bin",
            "research/work-items/RE-010-i3919-exchange-spot-deploy-user-genesis-115/records.json",
        ):
            self.assertIn(rel, pinned)
            self.assertEqual(pinned[rel], sha256(ROOT / rel))

        shard = json.loads(SHARD.read_text())
        self.assertEqual(shard["schema_version"], 1)
        windows = shard["windows"]
        self.assertEqual(len(windows), 3)
        self.assertEqual(
            [(w["start"], w["end"]) for w in windows],
            [
                (0x2C55A20, 0x2C56806),
                (0x55C8FE0, 0x55C9DC6),
                (0x55C9DD0, 0x55CABB6),
            ],
        )
        self.assertEqual(sum(w["end"] - w["start"] for w in windows), 10674)
        for w in windows:
            self.assertEqual(w["component"], "exchange")
            self.assertEqual(w["target"], "node115")
            self.assertEqual(w["unwind"]["result"], "equal")

        # Keep exchange.gates.identity false
        progress = json.loads((ROOT / "research/progress.json").read_text())
        self.assertIs(progress["components"]["exchange"]["gates"]["identity"], False)

    def test_manifest_hygiene_and_safety(self):
        manifest_path = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest_path.is_file())
        listed = {}
        for line in manifest_path.read_text().splitlines():
            if not line.strip():
                continue
            dig, rel = line.split("  ", 1)
            self.assertNotIn(rel, listed)
            p = PACKET / rel
            self.assertTrue(p.is_file(), f"missing manifested file: {rel}")
            self.assertEqual(sha256(p), dig, f"digest mismatch: {rel}")
            listed[rel] = dig

        actual = {
            str(p.relative_to(PACKET))
            for p in PACKET.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        }
        self.assertEqual(actual, set(listed), "MANIFEST.sha256 must pin 100% of packet files")

        # Zero registry dependencies in Cargo.lock
        lock_text = (PACKET / "harness/Cargo.lock").read_text()
        self.assertNotIn("registry+", lock_text)

        # First-party crates forbid unsafe_code
        for crate in ("base_l1map/src/lib.rs", "ext/src/lib.rs", "exch/src/main.rs"):
            src = (PACKET / "harness" / crate).read_text()
            self.assertIn("#![forbid(unsafe_code)]", src)

        # No host-specific home directory paths anywhere in text files of packet or shard
        host_prefix = "/" + "Users/"
        for p in list(PACKET.rglob("*")) + [SHARD]:
            if p.is_file() and p.suffix in (".md", ".json", ".py", ".toml", ".lock", ".rs", ".log", ".sha256"):
                self.assertNotIn(host_prefix, p.read_text(), f"host path leaked in {p}")

    @unittest.skipUnless(NODE.is_file(), "artifacts/node/115/hl-node not present")
    def test_verify_replay_and_controls(self):
        proc = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--controls"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        log_text = (PACKET / "offline.log").read_text()
        for line in proc.stdout.splitlines():
            self.assertIn(line, log_text)

        # Validate unwind records directly via tools/unwind_registry.py
        target = uc.load_target()
        shard = json.loads(SHARD.read_text())
        for w in shard["windows"]:
            self.assertTrue(ur.validate_unwind_record(w["unwind"], w["start"], target))

    def test_corruption_controls_without_node(self):
        bodies = (PACKET / "bodies.bin").read_bytes()
        doc = json.loads((PACKET / "records.json").read_text())
        for r in doc["records"]:
            length = r["end"] - r["start"]
            code = bodies[r["source_offset"] : r["source_offset"] + length]
            self.assertTrue(bp.compare(code, code, r["relocations"])["relocation_qualified"])
            masked = {m["offset"] + i for m in r["relocations"] for i in range(m["width"])}
            for at in range(0, length, 13):
                bad = bytearray(code)
                bad[at] ^= 0x01
                self.assertEqual(
                    bp.compare(code, bytes(bad), r["relocations"])["relocation_qualified"],
                    at in masked,
                )


if __name__ == "__main__":
    unittest.main()
