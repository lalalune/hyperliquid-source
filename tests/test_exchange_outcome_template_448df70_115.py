"""Unit tests for RE-010 #3919: node #115 exchange outcome template functions
0x448df70 (question, 1,077 B) and 0x448ec10 (register_template, 875 B).
"""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3919-exchange-outcome-template-448df70"
SHARD = ROOT / "research/byte-windows/exchange-outcome-template-448df70-115.json"


class TestExchangeOutcomeTemplate448df70(unittest.TestCase):
    def test_packet_files_and_manifest_complete(self):
        manifest = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        listed = {}
        for raw in manifest.read_text(encoding="utf-8").splitlines():
            if not raw.strip():
                continue
            digest, rel = raw.split("  ", 1)
            target = PACKET / rel
            self.assertTrue(target.is_file(), f"missing manifest entry {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"digest mismatch for {rel}")
            listed[target.resolve()] = digest
        # Every non-manifest file in the packet directory must be covered.
        for path in PACKET.rglob("*"):
            if path.is_file() and path.name != "MANIFEST.sha256":
                self.assertIn(path.resolve(), listed, f"unlisted packet file {path.relative_to(PACKET)}")

    def test_verify_check_and_self_test(self):
        proc = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--check", "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("check: PASS", proc.stdout)
        self.assertIn("self-test: PASS (6/6 negative corruption controls rejected)", proc.stdout)

    def test_register_check_and_shard_schema(self):
        proc = subprocess.run(
            [sys.executable, "-B", str(PACKET / "register.py"), "--check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("register-check: PASS", proc.stdout)

        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        self.assertEqual(shard["schema_version"], 1)
        self.assertEqual(len(shard["windows"]), 2)
        starts = [(w["start"], w["end"], w["end"] - w["start"]) for w in shard["windows"]]
        self.assertEqual(starts, [(0x448DF70, 0x448E3A5, 1077), (0x448EC10, 0x448EF7B, 875)])
        for w in shard["windows"]:
            self.assertEqual(w["component"], "exchange")
            self.assertEqual(w["target"], "node115")
            self.assertIn(w["unwind"]["result"], ("equal", "padding"))
            self.assertEqual(w["source"]["path"], "research/work-items/RE-010-i3919-exchange-outcome-template-448df70/bodies.bin")

    def test_no_target_bytes_patched_into_bodies(self):
        records = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        bodies = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(len(bodies), 1077 + 875)
        for fn in records["functions"]:
            body = bodies[fn["bodies_offset"] : fn["bodies_offset"] + fn["length"]]
            for rel in fn["relocations"]:
                off = rel["offset"]
                self.assertEqual(body[off : off + 4], b"\x00\x00\x00\x00")


if __name__ == "__main__":
    unittest.main()
