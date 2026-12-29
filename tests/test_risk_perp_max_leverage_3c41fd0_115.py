"""RE-007 (#3916): node #115 perp max-leverage lookup (0x3c41fd0, 341 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-perp-max-leverage-3c41fd0"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("risk_maxlev_3c41fd0_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RiskPerpMaxLeverage3c41fd0Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, callers, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 341)
        self.assertEqual(res["raw_equal_bytes"], 337)
        self.assertEqual(res["non_relocation_bytes"], 337)
        self.assertEqual(res["equal_non_relocation_bytes"], 337)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(res["raw_difference_offsets"], [71, 72, 73, 74])
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(callers, 3)
        self.assertEqual(rejected, 6)

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x3c41fd0")
        self.assertEqual(self.doc["target"]["va_end"], "0x3c42125")
        self.assertEqual(self.doc["target"]["bytes"], 341)
        self.assertIsNone(self.doc["target"]["lsda"])
        self.assertEqual(self.doc["target"]["got_slot"], "0x64e6b78")
        self.assertEqual(self.doc["target"]["got_caller_count"], 3)
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertFalse(self.doc["registered_in_byte_windows"])
        self.assertEqual(len(self.doc["external_witnesses"]), 1)
        self.assertEqual(self.doc["external_witnesses"][0]["target_va"], "0x3c43150")

    def test_no_overlap_with_byte_windows(self):
        bw_path = ROOT / "research/byte-windows.json"
        if bw_path.is_file():
            bw = json.loads(bw_path.read_text(encoding="utf-8"))
            for w in bw.get("windows", []):
                if w.get("target") == "node115":
                    self.assertFalse(
                        w["start"] <= 0x3C41FD0 < w["end"] or 0x3C41FD0 <= w["start"] < 0x3C42125,
                        f"Unexpected overlap with {w.get('id')}",
                    )

    def test_manifest_hashes_match(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-perp-max-leverage-3c41fd0/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'body.bin', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'offline.log', 'verify.py'])
        lines = [
            ln for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(lines), 8)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
