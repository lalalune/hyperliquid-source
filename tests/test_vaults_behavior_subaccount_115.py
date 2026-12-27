import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-node115-vaults-behavior-subaccount"

# Unreachable DWARF EH landing pads (only entered via _Unwind_Resume during a panic)
EXPECTED_NOT_EXECUTED = {
    "is_sub_account": [],
    "master_lookup": [],
    "new_sub_account_user": [
        "0x366af37", "0x366af3a", "0x366af3f", "0x366af42",
        "0x366af44", "0x366af47", "0x366af49", "0x366af4f", "0x366af52",
    ],
}


class VaultsBehaviorSubAccount115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-vaults-behavior-subaccount/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['../../../src/vaults/tests/sub_account_derive_address_115.rs', '../../../src/vaults/tests/sub_account_derive_address_115.tsv', '../../../src/vaults/tests/sub_account_is_sub_account_115.rs', '../../../src/vaults/tests/sub_account_is_sub_account_115.tsv', '../../../src/vaults/tests/sub_account_master_lookup_115.rs', '../../../src/vaults/tests/sub_account_master_lookup_115.tsv', 'README.md', 'offline.log', 'verification.json', 'verify.py'])
        mf = PKT / "MANIFEST.sha256"
        self.assertTrue(mf.is_file())
        checked = 0
        for line in mf.read_text().splitlines():
            if not line.strip():
                continue
            digest, rel = line.split(None, 1)
            path = PKT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)
            checked += 1
        self.assertGreaterEqual(checked, 4)

    def test_rows_rederive_and_controls_bite(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "verify.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("is_sub_account: 200 rows, 13 controls", proc.stdout)
        self.assertIn("master_lookup: 216 rows, 16 controls", proc.stdout)
        self.assertIn("new_sub_account_user: 51 rows, 14 controls", proc.stdout)
        result = json.loads((PKT / "verification.json").read_text())
        self.assertEqual(
            result["target_sha256"],
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        for name, info in result["sections"].items():
            self.assertEqual(info["not_executed"], EXPECTED_NOT_EXECUTED[name], name)
            self.assertGreaterEqual(len(info["controls"]), 7, name)
            for control in info["controls"]:
                self.assertTrue(control["rows_changed"] or control["stopped"], (name, control))
            rows = ROOT / info["rows"]["path"]
            self.assertEqual(hashlib.sha256(rows.read_bytes()).hexdigest(), info["rows"]["sha256"])


if __name__ == "__main__":
    unittest.main()
