"""RE-001: node #115 BTreeSet<AbstractionReturn> SeqVisitor::visit_seq (0x4820030, 513 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-btreeset-abstraction-return-visit-seq-4820030"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("btreeset_abstraction_return_4820030_verify", PACKET / "verify.py")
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

class BTreeSetAbstractionReturnVisitSeq4820030Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, callers, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 513)
        self.assertEqual(res["non_relocation_bytes"], 465)
        self.assertEqual(res["equal_non_relocation_bytes"], 465)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(callers, 1)
        self.assertEqual(rejected, 6)

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["component"], "foundation")
        self.assertEqual(self.doc["dependency"], "vendored-crates")
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x4820030")
        self.assertEqual(self.doc["target"]["va_end"], "0x4820231")
        self.assertEqual(self.doc["target"]["bytes"], 513)
        self.assertEqual(self.doc["target"]["fde_index"], 90114)
        self.assertEqual(self.doc["target"]["fde_va"], "0x12cd1fc")
        self.assertEqual(self.doc["target"]["cie_va"], "0x103d604")
        self.assertEqual(self.doc["target"]["lsda"], "0x352fcc")
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertTrue(self.doc["cfa_equal"])
        self.assertTrue(self.doc["lsda_equal"])
        self.assertFalse(self.doc["registered_in_byte_windows"])
        self.assertEqual(self.doc["compiled"]["body_path"], "body.hex")
        self.assertEqual(self.doc["compiled"]["body_encoding"], "hex")
        self.assertEqual(len(self.doc["compiled"]["relocations"]), 12)

    def test_no_other_window_overlaps(self):
        cov = json.loads((ROOT / "research/catalogue/byte-coverage.json").read_bytes())
        overlaps = other_overlapping_ids(cov.get("windows", []), 0x4820030, 0x4820231)
        self.assertEqual(overlaps, [])

    def test_manifest_hashes_match(self):
        lines = [
            ln for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertEqual(len(lines), 8)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
