"""Static #115 collision helper controls."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-012-i3911-a-collapse"
with patch.object(sys, "path", [str(HERE), *sys.path]), patch.dict(sys.modules):
    for name in ("proof", "replay", "verify", "verify_savep"):
        sys.modules.pop(name, None)
    import verify_collapse as proof


class Collapse(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.im = proof.image()
        cls.results = json.loads((HERE / "records.json").read_text())
        cls.src = bytes.fromhex((HERE / "rebuilt.hex").read_text())
        cls.rec = cls.results["record"]
        cls.target = cls.im.read(proof.START, 450)

    def test_exact_fde_and_caller(self):
        r = self.rec
        self.assertEqual(self.results["target_sha256"], proof.SHA256)
        self.assertEqual(self.results["caller"], proof.caller(self.im))
        self.assertEqual(self.im.exact_fde(proof.START), (r["start"], r["end"]))
        self.assertEqual(self.target.hex(), r["target"])
        self.assertEqual(proof.sha(self.target), r["target_body_sha256"])
        self.assertEqual(proof.sha(self.src), r["source_body_sha256"])
        self.assertEqual(proof.compare(self.src, self.target, r["relocations"]), r["comparison"])
        self.assertTrue(r["comparison"]["relocation_qualified"])
        self.assertEqual(r["comparison"]["raw_equal_bytes"], 434)
        self.assertEqual(r["relocations"], [
            dict(offset=off, kind=9, addend=-4) for off, _, _ in proof.FIELDS
        ])
        proof.check(self.im, self.target, r["bindings"])

    def test_byte_and_reference_corruption(self):
        fields = self.rec["relocations"]
        bindings = self.rec["bindings"]
        masked = {i for f in fields for i in range(f["offset"], f["offset"] + 4)}
        for i in range(len(self.target)):
            bad = bytearray(self.target)
            bad[i] ^= 1
            if i in masked:
                with self.assertRaisesRegex(ValueError, "redirect"):
                    proof.check(self.im, bad, bindings)
            else:
                self.assertFalse(proof.compare(self.src, bytes(bad), fields)["relocation_qualified"])
        for i in range(4):
            for key in ("symbol", "slot", "resolved"):
                wrong = [dict(b) for b in bindings]
                wrong[i][key] = bindings[i ^ 1][key]
                with self.assertRaises(ValueError):
                    proof.check(self.im, self.target, wrong)
