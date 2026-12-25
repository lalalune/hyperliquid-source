"""Tests for RE-001-i3925-p01-deposit-shares-narrow3 (node 115, issue 3925). No build is run here."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3925-p01-deposit-shares-narrow3"
NODE = ROOT / "artifacts/node/115/hl-node"


class VaultsDepositSharesNarrow3Tests(unittest.TestCase):
    def test_manifest(self):
        entries = [l.split(None, 1) for l in (PACKET / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertEqual(len(entries), 11)
        for digest, rel in entries:
            self.assertEqual(hashlib.sha256((PACKET / rel.strip()).read_bytes()).hexdigest(), digest, rel)

    def test_log(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("recorded: rebuilt add_deposit 2309 B, 520 insns; target 2367 B, 543 insns; equal normalized insns 378; "
                      "equal with registers masked 450", log)
        self.assertIn("recorded: call encodings (e8, ff15) (13, 6); sequence equal to target: True; out-of-line btree "
                      "Iter::next calls: 1; out-of-line l1_map Iter::next calls: 0", log)
        self.assertIn("control-cgu4: rebuilt add_deposit 2191 B", log)
        self.assertIn("control-inline-hint: rebuilt add_deposit 2594 B", log)
        self.assertIn("diag-print-imports: rebuilt add_deposit 2309 B, 520 insns", log)
        self.assertIn("RUSTFLAGS='' CARGO_TARGET_DIR=<fresh temp>", log)
        self.assertIn("registry windows overlapping 0x44ad9e0..0x44ae31f: []", log)
        self.assertNotIn("/home/", log)
        readme = (PACKET / "README.md").read_text()
        self.assertIn("partial, narrows", readme)
        self.assertIn("No window is registered", readme)

    def test_harness_changes(self):
        h = (PACKET / "harness/Cargo.toml").read_text()
        self.assertIn("codegen-units = 3", h)
        self.assertNotIn("RUSTFLAGS", h)
        m = (PACKET / "harness/bin/src/vault/l1_map.rs").read_text()
        self.assertIn("    // No inline hint (narrow3 README)", m)

    @unittest.skipUnless(NODE.exists(), "node binary not present")
    def test_target_facts(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "narrow3.py")], cwd=str(ROOT),
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("direct calls to 0x37c2a90 (btree Iter::next): 7 at", out)
        self.assertIn("0x41765b3", out)
        log = (PACKET / "offline.log").read_text()
        for line in out.splitlines():
            if line.startswith("registry windows overlapping"):
                # The log predates the window that RE-001-node115-vaults-add-deposit registered for this function.
                self.assertIn(line.split(": ", 1)[1], ("[]", "['node115-node115-vaults-add-deposit-44ad9e0']"))
                continue
            self.assertIn(line, log)


if __name__ == "__main__":
    unittest.main()
