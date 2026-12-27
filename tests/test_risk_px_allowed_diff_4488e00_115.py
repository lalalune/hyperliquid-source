"""RE-001: node #115 risk order price allowed-diff guard (0x4488e00, 2,030 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-risk-px-allowed-diff-4488e00"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("risk_px_allowed_diff_4488e00_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RiskPxAllowedDiff4488e00Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, callers, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 2030)
        self.assertEqual(res["non_relocation_bytes"], 1910)
        self.assertEqual(res["equal_non_relocation_bytes"], 1910)
        self.assertEqual(res["relocation_count"], 30)
        self.assertTrue(res["relocation_qualified"])
        self.assertTrue(res["cie_exact"])
        self.assertTrue(res["cfa_exact"])
        self.assertTrue(res["no_lsda"])
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(callers, 9)
        expected_rejected = 12 if self.verifier.resolve_target_binary() is not None else 11
        self.assertEqual(rejected, expected_rejected)

    def test_evidence_metadata(self):
        self.assertEqual(self.doc["target"]["binary_sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x4488e00")
        self.assertEqual(self.doc["target"]["va_end"], "0x44895ee")
        self.assertEqual(self.doc["target"]["size_bytes"], 2030)
        self.assertEqual(len(self.doc["target"]["indirect_callers"]), 9)
        self.assertTrue(self.doc["target"]["no_lsda"])
        self.assertEqual(self.doc["toolchain"]["external_crates"], 0)
        self.assertEqual(self.doc["toolchain"]["llvm_args"], [])
        self.assertTrue(self.doc["toolchain"]["forbid_unsafe"])

    def test_manifest_hashes(self):
        lines = [
            ln.strip()
            for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
