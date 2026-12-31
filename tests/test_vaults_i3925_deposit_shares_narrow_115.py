"""Tests for RE-001-i3925-vaults-deposit-shares-narrow (node 115, issue 3925). No build is run here."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from vaults_deposit_replay import check_deposit_replay  # noqa: E402

PACKET = ROOT / "research/work-items/RE-001-i3925-vaults-deposit-shares-narrow"
NODE = ROOT / "artifacts/node/115/hl-node"


class VaultsDepositSharesNarrowTests(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3925-vaults-deposit-shares-narrow/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/bin/src/vault.rs', 'harness/bin/src/vault/l1_map.rs', 'narrow.py', 'offline.log'])
        entries = [l.split(None, 1) for l in (PACKET / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertEqual(len(entries), 11)
        for digest, rel in entries:
            self.assertEqual(hashlib.sha256((PACKET / rel.strip()).read_bytes()).hexdigest(), digest, rel)

    def test_log(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("rebuilt add_deposit 2546 B, 591 insns; target 2367 B, 543 insns; equal normalized insns 199", log)
        self.assertIn("rebuilt call encodings (e8 direct, ff15 GOT): (12, 7)", log)
        self.assertIn("target call encodings (e8 direct, ff15 GOT): (13, 6)", log)
        self.assertIn("rebuilt add_deposit calls btree Iter::next: False", log)
        self.assertIn("registry windows overlapping 0x44ad9e0..0x44ae31f: []", log)
        self.assertNotIn("/home/", log)
        readme = (PACKET / "README.md").read_text()
        self.assertIn("partial, narrows", readme)
        self.assertNotIn("matches", readme.lower())

    @unittest.skipUnless(NODE.exists(), "node binary not present")
    def test_target_facts(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "narrow.py")], cwd=str(ROOT),
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("target FDE 0x44ad9e0 size 2367", out)
        self.assertIn("target direct call 0x3905690 x2 FDE size 0x3aa", out)
        self.assertIn("target direct call 0x37c2a90 x1 FDE size 0x22c", out)
        log = (PACKET / "offline.log").read_text()
        check_deposit_replay(self, out, log)


if __name__ == "__main__":
    unittest.main()
