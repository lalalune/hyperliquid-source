"""Tests for RE-001-i3925-vaults-deposit-output-drop (node 115, issue 3925)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3925-vaults-deposit-output-drop"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402

START, END = 0x44E1250, 0x44E13BB
OTHER = ["0x2c97170", "0x51c1890", "0x5631820", "0x5b1c630"]


class VaultsDepositOutputDropTests(unittest.TestCase):
    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().split(chr(10))
        entries = [l.split(None, 1) for l in lines if l.strip()]
        self.assertEqual({rel.strip().lstrip("*") for _, rel in entries}, {'README.md', 'bodies.bin', 'callers.py', 'control.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/err.rs', 'harness/base/src/lib.rs', 'harness/base/src/vault.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/consume.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/vault_new.rs', 'offline.log', 'records.json', 'register.py', 'verify.py'})
        for digest, rel in entries:
            rel = rel.strip().lstrip("*")
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertIn("forbid(unsafe_code)", (PACKET / "harness/l1/src/lib.rs").read_text())
        self.assertIn("V15(Option<u64>, String, String)", (PACKET / "harness/base/src/vault.rs").read_text())

    def test_verify_committed(self):
        out = subprocess.run([sys.executable, str(PACKET / "verify.py")], cwd=str(ROOT), capture_output=True,
                             text=True, check=True).stdout
        self.assertIn("1 FDE relocation-qualified, 363 B, 0 non-relocation differences", out)
        self.assertIn("\x27bit_flips_rejected\x27: 327", out)
        self.assertIn("jump table 0x7d0004 24 entries equal", out)

    def test_registered_once(self):
        reg = bp.load_registry(ROOT)
        rec, = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual((rec["start"], rec["end"]), (START, END))
        ws = [w for w in reg["windows"] if w["id"] == rec["id"]]
        self.assertEqual(len(ws), 1)
        w = ws[0]
        # Drop glue is sysroot:core by the owners-packet convention; RE-001-i3925-vaults-function-inventory moved it.
        self.assertEqual((w["start"], w["end"], w["component"], w.get("dependency")), (START, END, "foundation", "rust-core"))
        self.assertEqual(w["target_body_sha256"], rec["target_body_sha256"])
        overlap = [o["id"] for o in reg["windows"] if o["id"] != w["id"] and o["start"] < END and START < o["end"]]
        self.assertEqual(overlap, [])
        self.assertEqual([c["start"] for c in rec["unclaimed_other_copies"]], OTHER)
        self.assertTrue(all(c["jump_table_labels_equal"] for c in rec["unclaimed_other_copies"]))
        for c in OTHER:
            self.assertFalse([o["id"] for o in reg["windows"] if o["id"].startswith("node115-i3925-vaults")
                              and o["start"] == int(c, 16)], c)


if __name__ == "__main__":
    unittest.main()
