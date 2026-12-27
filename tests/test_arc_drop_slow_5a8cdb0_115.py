"""RE-001: node #115 Arc<TargetState>::drop_slow (0x5a8cdb0..0x5a8cf3b, 395 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-arc-drop-slow-5a8cdb0"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("arc_drop_slow_5a8cdb0_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ArcDropSlow5a8cdb0Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, rejected = self.verifier.verify(rebuild_flag=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 395)
        self.assertEqual(res["non_relocation_bytes"], 327)
        self.assertEqual(res["equal_non_relocation_bytes"], 327)
        self.assertEqual(res["raw_equal_bytes"], 337)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(rejected, 6)

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x5a8cdb0")
        self.assertEqual(self.doc["target"]["va_end"], "0x5a8cf3b")
        self.assertEqual(self.doc["target"]["bytes"], 395)
        self.assertEqual(self.doc["target"]["fde_index"], 128263)
        self.assertEqual(self.doc["target"]["lsda_va"], "0x3eb128")
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertTrue(self.doc["compiled"]["lsda_equal"])
        self.assertEqual(self.doc["compiled"]["external_crates"], 0)
        self.assertTrue(self.doc["compiled"]["forbid_unsafe_code_app_and_reg"])
        self.assertEqual(len(self.doc["compiled"]["relocations"]), 17)

    def test_zero_overlap_in_byte_coverage(self):
        cov = json.loads((ROOT / "research/catalogue/byte-coverage.json").read_bytes())
        overlaps = [
            w["id"] for w in cov.get("windows", [])
            if w.get("target") == "node115"
            and w["start"] < 0x5A8CF3B
            and 0x5A8CDB0 < w["end"]
        ]
        self.assertEqual(overlaps, [])

    def test_manifest_hashes_match(self):
        lines = [
            ln for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertEqual(len(lines), 13)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
