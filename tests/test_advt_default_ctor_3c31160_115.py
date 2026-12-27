"""RE-010: node #115 Exchange digest signature tracker default ctor (0x3c31160, 204 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-advt-default-ctor-3c31160"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("advt_default_ctor_3c31160_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AdvtDefaultCtor3c31160Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, got_callers, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 204)
        self.assertEqual(res["non_relocation_bytes"], 180)
        self.assertEqual(res["equal_non_relocation_bytes"], 180)
        self.assertEqual(res["raw_equal_bytes"], 181)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(got_callers, 12)
        self.assertEqual(rejected, 6)

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x3c31160")
        self.assertEqual(self.doc["target"]["va_end"], "0x3c3122c")
        self.assertEqual(self.doc["target"]["bytes"], 204)
        self.assertEqual(self.doc["target"]["fde_index"], 66774)
        self.assertEqual(self.doc["target"]["fde_va"], "0x1243e78")
        self.assertEqual(self.doc["target"]["cie_va"], "0x103d604")
        self.assertEqual(self.doc["target"]["lsda"], "0x2f81ac")
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertTrue(self.doc["lsda_equal"])
        self.assertTrue(self.doc["rodata_cst16_equal"])
        self.assertTrue(self.doc["registered_in_byte_windows"])
        self.assertEqual(self.doc["compiled"]["body_path"], "body.hex")
        self.assertEqual(self.doc["compiled"]["body_encoding"], "hex")
        self.assertEqual(len(self.doc["compiled"]["relocations"]), 6)

    def test_only_the_registered_window_overlaps(self):
        found = []
        for fp in [ROOT / "research/byte-windows.json", *sorted((ROOT / "research/byte-windows").glob("*.json"))]:
            for w in json.loads(fp.read_text(encoding="utf-8")).get("windows", []):
                if w.get("target") == "node115" and w["start"] < 0x3C3122C and 0x3C31160 < w["end"]:
                    found.append((w["id"], w["start"], w["end"]))
        self.assertEqual(found, [("node115-abci-advt-default-3c31160", 0x3c31160, 0x3c3122c)])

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
