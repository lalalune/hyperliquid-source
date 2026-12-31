"""Offline verification tests for node #115 exchange apply twins (0x2a89500, 0x55a07e0, 0x55a12e0)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-exchange-apply-2a89500"
SHARD = ROOT / "research/byte-windows/re-010-exchange-apply-2a89500-115.json"
REGISTRY = ROOT / "research/byte-windows.json"
NODE = ROOT / "artifacts/node/115/hl-node"

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class ExchangeApply2a89500Tests(unittest.TestCase):
    def test_packet_manifest_and_offline_hygiene(self):
        manifest = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        rows = {}
        for line in manifest.read_text().splitlines():
            if not line.strip():
                continue
            digest, rel = line.split("  ", 1)
            self.assertEqual(len(digest), 64)
            target = PACKET / rel
            self.assertTrue(target.is_file(), f"missing manifest target: {rel}")
            self.assertEqual(sha256_file(target), digest, f"digest mismatch: {rel}")
            rows[rel] = digest

        actual = {
            str(p.relative_to(PACKET))
            for p in PACKET.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        }
        self.assertEqual(set(rows), actual, "MANIFEST.sha256 must list every packet file")

        host_prefix = "/" + "Users/"
        host_prefix_b = host_prefix.encode("ascii")
        lock_text = (PACKET / "harness/Cargo.lock").read_text()
        self.assertNotIn("registry+", lock_text)
        self.assertNotIn(host_prefix, lock_text)
        for rel in rows:
            raw = (PACKET / rel).read_bytes()
            self.assertNotIn(host_prefix_b, raw, f"host path leaked into {rel}")

    def test_shard_registration_and_pins(self):
        shard_rel = "research/byte-windows/re-010-exchange-apply-2a89500-115.json"
        reg = json.loads(REGISTRY.read_text())
        self.assertIn(shard_rel, reg["shards"])
        pins = reg["evidence_sha256"]
        for rel in (
            shard_rel,
            "research/work-items/RE-010-node115-exchange-apply-2a89500/bodies.bin",
            "research/work-items/RE-010-node115-exchange-apply-2a89500/records.json",
        ):
            self.assertIn(rel, pins)
            self.assertEqual(pins[rel], sha256_file(ROOT / rel))

        shard = json.loads(SHARD.read_text())
        self.assertEqual(shard["schema_version"], 1)
        windows = shard["windows"]
        self.assertEqual([w["start"] for w in windows], [0x2A89500, 0x55A07E0, 0x55A12E0])
        self.assertEqual([w["end"] for w in windows], [0x2A8A000, 0x55A12E0, 0x55A1DE0])
        for idx, w in enumerate(windows):
            self.assertEqual(w["component"], "exchange")
            self.assertEqual(w["target"], "node115")
            self.assertNotIn("dependency", w)
            self.assertEqual(w["relocations"]["pointer"], ["records", idx, "relocations"])

    @unittest.skipUnless(NODE.is_file(), "node #115 is not present")
    def test_verify_replay_and_controls(self):
        run = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py")],
            capture_output=True,
            text=True,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        log = (PACKET / "offline.log").read_text()
        for line in run.stdout.strip().splitlines():
            self.assertIn(line, log)

        ctrl = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--controls"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(ctrl.returncode, 0, ctrl.stderr)
        self.assertIn("single-byte flips=7920", ctrl.stdout)

    @unittest.skipUnless(NODE.is_file(), "node #115 is not present")
    def test_unwind_records_and_negative_controls(self):
        target = uc.load_target()
        shard = json.loads(SHARD.read_text())
        for w in shard["windows"]:
            uw = w["unwind"]
            self.assertTrue(ur.validate_unwind_record(uw, w["start"], target))
            bad = dict(uw, record=("0" if uw["record"][0] != "0" else "1") + uw["record"][1:])
            with self.assertRaises(ValueError):
                ur.validate_unwind_record(bad, w["start"], target)

    def test_cross_twin_and_byte_flip_rejection_without_node(self):
        bodies = (PACKET / "bodies.bin").read_bytes()
        doc = json.loads((PACKET / "records.json").read_text())
        noop = bodies[:2816]
        rec_body = bodies[2816:5632]
        self.assertEqual(len(bodies), 5632)
        masks0 = [{"offset": r["offset"], "kind": r["kind"], "width": 4, "addend": r["addend"]} for r in doc["records"][0]["relocations"]]
        self.assertTrue(compare(noop, noop, masks0)["relocation_qualified"])
        self.assertFalse(compare(noop, rec_body, masks0)["relocation_qualified"])


if __name__ == "__main__":
    unittest.main()
