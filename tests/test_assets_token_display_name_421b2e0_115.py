"""RE-004 (#3908): node #115 token display-name resolver (0x421b2e0, 331 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-token-display-name-421b2e0"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("assets_tokdisp_421b2e0_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AssetsTokenDisplayName421b2e0Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, callers, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 331)
        self.assertEqual(res["raw_equal_bytes"], 270)
        self.assertFalse(res["relocation_qualified"])
        self.assertEqual(callers, 61)
        self.assertEqual(rejected, 6)

    def test_honest_claim_and_target_identity(self):
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x421b2e0")
        self.assertEqual(self.doc["target"]["va_end"], "0x421b42b")
        self.assertEqual(self.doc["target"]["bytes"], 331)
        self.assertEqual(self.doc["target"]["fde_index"], 75798)
        self.assertEqual(self.doc["target"]["cie_va"], "0xca6ed8")
        self.assertIsNone(self.doc["target"]["lsda"])
        self.assertFalse(self.doc["relocation_qualified"])
        self.assertFalse(self.doc["registered_in_byte_windows"])
        self.assertEqual(len(self.doc["external_witnesses"]), 11)

    def test_not_already_registered_in_direct_byte_windows(self):
        bw_path = ROOT / "research/byte-windows.json"
        if bw_path.is_file():
            bw = json.loads(bw_path.read_text(encoding="utf-8"))
            for w in bw.get("windows", []):
                if w.get("target") == "node115":
                    self.assertFalse(
                        w["start"] <= 0x421B2E0 < w["end"] or 0x421B2E0 <= w["start"] < 0x421B42B,
                        f"Unexpected overlap with {w.get('id')}",
                    )

    def test_manifest_hashes_match(self):
        lines = [
            ln for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
