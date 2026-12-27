"""Tests for RE-001-node115-agy-dex-registry-relocation-fields-w2 (0x2beecd0 audited operand placement)."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-agy-dex-registry-relocation-fields-w2"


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


class TestAgyDexRegistryRelocationFieldsW2(unittest.TestCase):
    def test_verify_self_test(self):
        out = subprocess.check_output(
            [sys.executable, "-B", str(PKT / "verify.py"), "--self-test"],
            cwd=str(ROOT),
            text=True,
        )
        self.assertIn("SELF-TEST PASS: 1 window (1990/1990 B raw-equal, 26 relocations audited, 7/7 controls rejected)", out)

    def test_manifest_sha256(self):
        entries = manifest_entries((PKT / "MANIFEST.sha256").read_text(encoding="utf-8"))
        files = {p.relative_to(PKT).as_posix() for p in PKT.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries), files)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
