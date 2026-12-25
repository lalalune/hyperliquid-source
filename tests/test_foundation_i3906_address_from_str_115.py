"""Verification tests for RE-001-i3906-foundation-address-from-str (node #115)."""

from __future__ import annotations

import glob
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3906-foundation-address-from-str"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import verify_packets  # noqa: E402


class TestFoundationAddressFromStr115(unittest.TestCase):
    def test_manifest_hashes(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        entries = verify_packets.parse_manifest(manifest)
        self.assertGreaterEqual(len(entries), 10)
        for digest, rel in entries:
            path = PACKET / rel
            self.assertTrue(path.is_file(), f"missing manifest file {rel}")
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"sha256 mismatch for {rel}")

    def test_records_schema_and_relocs(self) -> None:
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(doc["target_sha256"], TARGET_SHA256)
        self.assertEqual(doc["total_windows"], 1)
        self.assertEqual(doc["total_bytes"], 769)
        rec = doc["records"][0]
        self.assertIsInstance(rec["start"], int)
        self.assertIsInstance(rec["end"], int)
        self.assertEqual(rec["start"], 0x150D640)
        self.assertEqual(rec["end"], 0x150D941)
        self.assertEqual(rec["component"], "foundation")
        self.assertEqual(rec["body_sha256"], rec["source_body_sha256"])
        self.assertEqual(rec["non_reloc_diff_bytes"], 0)
        self.assertTrue(rec["relocation_qualified"])
        self.assertEqual(len(rec["relocations"]), 14)
        for rel in rec["relocations"]:
            self.assertIsInstance(rel["offset"], int)
            self.assertIsInstance(rel["kind"], int)
            self.assertEqual(rel["width"], 4)
            self.assertIsInstance(rel["addend"], int)

        # Verify zero live shard overlaps (excluding own ID after registration).
        for shard in sorted(glob.glob(str(ROOT / "research/byte-windows/*.json"))):
            data = json.loads(pathlib.Path(shard).read_text())
            ws = data.get("windows", data) if isinstance(data, dict) else data
            for w in ws:
                if w.get("id") == rec["id"]:
                    continue
                ws_s, ws_e = int(w["start"]), int(w["end"])
                self.assertTrue(
                    rec["end"] <= ws_s or rec["start"] >= ws_e,
                    f"overlap with {w.get('id')} in {os.path.basename(shard)}",
                )

        # Ensure no host path or IP leaks in text artifacts.
        for name in ("README.md", "records.json", "offline.log"):
            txt = (PACKET / name).read_text()
            for forbidden in ("/home/", "/srv/", "/tmp/", "57.128."):
                self.assertNotIn(forbidden, txt, f"leak {forbidden!r} in {name}")

    def test_verify_check_and_rebuild(self) -> None:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-O", "-B", str(PACKET / "verify.py"), "--check"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"verify.py --check failed:\n{proc.stdout}\n{proc.stderr}")
        self.assertIn("non_reloc_diffs=0, rq=True", proc.stdout)
        self.assertIn("5 passed; 0 failed", proc.stdout)
        self.assertIn("binary_negative_controls: 4/4 rejected", proc.stdout)
        self.assertIn("source_negative_controls: 2/2 rejected", proc.stdout)


if __name__ == "__main__":
    unittest.main()
