"""RE-010 #3912: offline tests for the matched MultiSigPayload buffered-content reader (0x20f00b0) in node #115."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-multisig-payload-20f00b0"
SHARD = ROOT / "research/byte-windows/re-010-multisig-payload-20f00b0-115.json"
REGISTRY = ROOT / "research/byte-windows.json"
PROGRESS = ROOT / "research/progress.json"
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class MultiSigPayload20f00b0Test(unittest.TestCase):
    def test_manifest_complete_and_clean(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        rows = [line.split("  ", 1) for line in manifest.read_text().splitlines() if line.strip()]
        listed = {rel for _, rel in rows}
        actual = {
            str(p.relative_to(PACKET))
            for p in PACKET.rglob("*")
            if p.is_file() and "__pycache__" not in p.parts
        } - {"MANIFEST.sha256"}
        self.assertEqual(listed, actual, "MANIFEST.sha256 must pin 100% of committed packet files")
        self.assertEqual(list(PACKET.rglob("__pycache__")), [], "no __pycache__ allowed inside packet")
        for digest, rel in rows:
            self.assertEqual(sha256_file(PACKET / rel), digest, rel)

    def test_harness_source_hygiene(self) -> None:
        for root_rs in (
            PACKET / "harness/src/lib.rs",
            PACKET / "harness/src/main.rs",
            PACKET / "harness/u/src/lib.rs",
        ):
            self.assertTrue(root_rs.read_text().startswith("#![forbid(unsafe_code)]"), str(root_rs))
        lock_text = (PACKET / "harness/Cargo.lock").read_text()
        self.assertNotIn("registry+", lock_text, "Cargo.lock must remain 100% offline/vendored")
        for text_file in (
            PACKET / "README.md",
            PACKET / "offline.log",
            PACKET / "records.json",
            PACKET / "build.sh",
            PACKET / "harness/Cargo.toml",
            PACKET / "harness/Cargo.lock",
            PACKET / "harness/jem/Cargo.toml",
            SHARD,
        ):
            content = text_file.read_text()
            self.assertNotIn("/Users/", content, f"absolute user path leaked in {text_file.name}")

    def test_registry_shard_and_gates(self) -> None:
        reg = json.loads(REGISTRY.read_text())
        shard_rel = "research/byte-windows/re-010-multisig-payload-20f00b0-115.json"
        self.assertIn(shard_rel, reg["shards"])
        shard = json.loads(SHARD.read_text())
        self.assertEqual(shard["schema_version"], 1)
        self.assertEqual(len(shard["windows"]), 1)
        win = shard["windows"][0]
        self.assertEqual(win["id"], "node115-i3912-multisig-payload-20f00b0")
        self.assertEqual(win["component"], "action-wire")
        self.assertNotIn("dependency", win)
        self.assertEqual((win["start"], win["end"]), (0x20F00B0, 0x20F128A))
        self.assertEqual(win["source"]["length"], 4570)
        self.assertEqual(win["unwind"]["result"], "equal")
        self.assertEqual(win["unwind"]["record"], "0461f5b59f566021")
        self.assertEqual((win["unwind"]["fde_bytes"], win["unwind"]["lsda_bytes"]), (84, 213))

        pinned = reg["evidence_sha256"]
        for rel in (
            shard_rel,
            "research/work-items/RE-010-node115-multisig-payload-20f00b0/bodies.bin",
            "research/work-items/RE-010-node115-multisig-payload-20f00b0/records.json",
        ):
            self.assertEqual(pinned.get(rel), sha256_file(ROOT / rel), rel)

        progress = json.loads(PROGRESS.read_text())["components"]["action-wire"]
        self.assertFalse(progress["gates"]["identity"], "action-wire.gates.identity must remain false")

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_verify_controls_and_unwind_registry(self) -> None:
        if sha256_file(TARGET) != TARGET_SHA:
            self.skipTest("node #115 binary digest mismatch")
        proc = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--controls"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("non-reloc=4166/4166", proc.stdout)
        self.assertIn("diffs=0", proc.stdout)
        self.assertIn("4166 exhaustive byte flips rejected", proc.stdout)
        self.assertIn("unwind=equal (0461f5b59f566021, FDE=84 B, LSDA=213 B)", proc.stdout)
        self.assertIn("control rejected: historical 70-byte open-reader candidate", proc.stdout)
        self.assertGreaterEqual(proc.stdout.count("control rejected:"), 22)

        win = json.loads(SHARD.read_text())["windows"][0]
        target = uc.Image(TARGET.read_bytes(), uc.TARGET_NAMES)
        self.assertTrue(ur.validate_unwind_record(win["unwind"], win["start"], target))


if __name__ == "__main__":
    unittest.main()
