"""RE-007: node #115 outcome template ID registration check (0x448e3b0, 664 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-outcome-check-new-ids-448e3b0"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("outcome_check_new_ids_448e3b0_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod




def other_overlapping_ids(windows, start, end):
    """Ids of node115 windows overlapping [start, end), sparing only the
    first window registered with exactly that extent (this packet's own).
    A second window with the same extent is another window and is named."""
    ids, spared = [], False
    for w in windows:
        if w.get("target") != "node115":
            continue
        if (w["start"], w["end"]) == (start, end) and not spared:
            spared = True
            continue
        if w["start"] < end and start < w["end"]:
            ids.append(w["id"])
    return ids

class OutcomeCheckNewIds448e3b0Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass_offline(self):
        res, callers, rejected = self.verifier.verify(rebuild=False, controls=True, offline=True, quiet=True)
        self.assertEqual(res["bytes"], 664)
        self.assertEqual(res["non_relocation_bytes"], 616)
        self.assertEqual(res["equal_non_relocation_bytes"], 616)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(callers, 2)
        self.assertEqual(rejected, 6)

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["component"], "exchange")
        self.assertEqual(self.doc["credit"], "first-party")
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x448e3b0")
        self.assertEqual(self.doc["target"]["va_end"], "0x448e648")
        self.assertEqual(self.doc["target"]["bytes"], 664)
        self.assertEqual(self.doc["target"]["fde_index"], 114994)
        self.assertEqual(self.doc["target"]["fde_va"], "0x12a583c")
        self.assertEqual(self.doc["target"]["cie_va"], "0x103d604")
        self.assertEqual(self.doc["target"]["lsda"], "0x33b3c4")
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertTrue(self.doc["cfa_equal"])
        self.assertTrue(self.doc["lsda_equal"])
        self.assertFalse(self.doc["registered_in_byte_windows"])
        self.assertEqual(self.doc["compiled"]["body_path"], "body.hex")
        self.assertEqual(self.doc["compiled"]["body_encoding"], "hex")
        self.assertEqual(len(self.doc["compiled"]["relocations"]), 12)

    def test_no_other_window_overlaps(self):
        cov = json.loads((ROOT / "research/catalogue/byte-coverage.json").read_bytes())
        overlaps = other_overlapping_ids(cov.get("windows", []), 0x448E3B0, 0x448E648)
        self.assertEqual(overlaps, [])

    def test_manifest_hashes_match(self):
        lines = [
            ln for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertEqual(len(lines), 11)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
