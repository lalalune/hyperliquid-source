"""Unit tests for RE-010-node115-agy-action-dispatch-reg-deployer-420d7f0."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-010-node115-agy-action-dispatch-reg-deployer-420d7f0"
SHARD = ROOT / "research/byte-windows/agy-action-dispatch-reg-deployer-420d7f0.json"


def manifest_entries(text):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        digest, sep, name = line.partition("  ")
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f"malformed MANIFEST line: {line!r}")
        if name.startswith("/") or ".." in name.split("/"):
            raise ValueError(f"MANIFEST name escapes the packet: {name!r}")
        if name in entries:
            raise ValueError(f"duplicate MANIFEST entry: {name!r}")
        entries[name] = digest
    return entries


class TestActionDispatchRegDeployer420d7f0(unittest.TestCase):
    def test_manifest_sha256(self):
        entries = manifest_entries((PKT / "MANIFEST.sha256").read_text(encoding="utf-8"))
        files = {p.relative_to(PKT).as_posix() for p in PKT.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries), files)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)

    def test_verify_self_test(self) -> None:
        r = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--self-test"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("SELF-TEST PASS", r.stdout)

    def test_shard_schema_and_no_overlap(self) -> None:
        doc = json.loads(SHARD.read_text())
        self.assertEqual(doc["schema_version"], 1)
        self.assertEqual(len(doc["windows"]), 1)
        w = doc["windows"][0]
        self.assertEqual(w["start"], 0x420D7F0)
        self.assertEqual(w["end"], 0x420D9CB)
        self.assertIsNone(w["relocations"])
        # Verify 0 overlap with live byte-windows.json
        bw = json.loads((ROOT / "research/byte-windows.json").read_text())
        for sp in bw["shards"]:
            if sp == SHARD.relative_to(ROOT).as_posix():
                continue
            sd = json.loads((ROOT / sp).read_text())
            for ow in sd.get("windows", []):
                if ow.get("section", ".text") != ".text":
                    continue
                self.assertFalse(
                    max(w["start"], ow["start"]) < min(w["end"], ow["end"]),
                    f"overlap with {ow['id']} in {sp}",
                )


if __name__ == "__main__":
    unittest.main()
