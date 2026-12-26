"""Tests for RE-001-i3925-vaults-subaccount-modify-narrow (node 115, issue 3925). No build is run here."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3925-vaults-subaccount-modify-narrow"
NODE = ROOT / "artifacts/node/115/hl-node"


class VaultsSubAccountModifyNarrowTests(unittest.TestCase):
    def test_manifest(self):
        entries = [l.split(None, 1) for l in (PACKET / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertEqual({rel.strip() for _, rel in entries}, {'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/eq/Cargo.toml', 'harness/eq/src/lib.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/err.rs', 'harness/l1/src/hash.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/map.rs', 'harness/l1/src/sub_account.rs', 'harness/l1/src/vault.rs', 'narrow.py', 'offline.log', 'README.md'})
        for digest, rel in entries:
            self.assertEqual(hashlib.sha256((PACKET / rel.strip()).read_bytes()).hexdigest(), digest, rel)

    def test_log(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("rebuilt insns 139, target insns 157", log)
        self.assertIn("rebuilt 0x158 sites payload offsets: [['0x18', '0x8'], ['0x8']]", log)
        self.assertIn("rebuilt 0x158 sites payload offsets: [[], ['0x8']]", log)
        self.assertIn("(control: check_len takes err by value)", log)
        self.assertIn("registry windows overlapping 0x366b0d0..0x366b350: []", log)
        self.assertNotIn("/home/", log)
        readme = (PACKET / "README.md").read_text()
        self.assertIn("partial, narrows", readme)
        self.assertNotIn("matches", readme.lower().replace("not matched", ""))

    @unittest.skipUnless(NODE.exists(), "node binary not present")
    def test_target_facts(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "narrow.py")], cwd=str(ROOT),
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("target 0x158 sites payload offsets: [['0x18', '0x8'], ['0x8']]", out)
        self.assertIn("target distinct landing pads: 2 ['0x366b324', '0x366b329']", out)
        self.assertIn("'mov[r14],0x158', 'mov[r14+0x8],r13'", out)
        log = (PACKET / "offline.log").read_text()
        for line in out.splitlines():
            self.assertIn(line, log)


if __name__ == "__main__":
    unittest.main()
