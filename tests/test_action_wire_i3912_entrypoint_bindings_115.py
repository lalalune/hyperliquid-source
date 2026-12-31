"""Verify DEF-08 (#3912) action-wire EIP-712 & error-template entrypoint bindings against node #115."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3912-action-wire-entrypoint-bindings"

SPEC = importlib.util.spec_from_file_location("aw_def08_bindings_115", PACKET / "verify.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class ActionWireEntrypointBindingsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = mod.verify_bindings(ROOT)
        cls.doc_bytes = (json.dumps(cls.doc, indent=2, sort_keys=True) + "\n").encode("utf-8")

    def test_committed_records_match_live_node115_verification(self):
        self.assertEqual((PACKET / "records.json").read_bytes(), self.doc_bytes)
        s = self.doc["summary"]
        self.assertEqual(s["library_helper_fdes"], 3)
        self.assertEqual(s["first_party_core_entrypoints"], 14)
        self.assertEqual(s["first_party_eip712_wrappers"], 38)
        self.assertEqual(s["total_first_party_entrypoints"], 52)
        self.assertGreater(s["total_first_party_bytes"], 60_000)

    def test_library_helpers_strictly_separated_from_first_party_entrypoints(self):
        lib_vas = {r["start"] for r in self.doc["library_helpers"]}
        self.assertEqual(lib_vas, {0x44E5DB0, 0x1680500, 0x169E950})
        fp_vas = (
            {r["start"] for r in self.doc["first_party_core_entrypoints"]}
            | {r["start"] for r in self.doc["user_signed_eip712_wrappers"]}
        )
        self.assertFalse(lib_vas & fp_vas)

    def test_negative_controls_digest_shift_and_got_edge_corruption(self):
        # 1. Wrong target binary digest rejected before ELF parsing
        with self.assertRaisesRegex(ValueError, "size/digest mismatch"):
            mod.load_image(b"not-hl-node-115")

        # 2. Mid-FDE shifted VA rejected by exact_fde
        blob = (ROOT / mod.TARGET_REL).read_bytes()
        img = mod.load_image(blob)
        with self.assertRaises(Exception):
            img.exact_fde(0x46EF710 + 1)

        # 3. Swapping library helper 0x44e5db0 or 0x1680500 into FIRST_PARTY_CORE is rejected
        orig = list(mod.FIRST_PARTY_CORE)
        try:
            mod.FIRST_PARTY_CORE = [("bad_misattribution", 0x44E5DB0, "eip712-signing")]
            with self.assertRaisesRegex(ValueError, "misclassified as first-party"):
                mod.verify_bindings(ROOT, blob=blob)
        finally:
            mod.FIRST_PARTY_CORE = orig

        # 4. Corrupting the GOT 0x64df6f0 -> 0x1680500 binding in UserError::fmt fails edge verification
        rel = dict(img.relative())
        rel[mod.CORE_FMT_WRITE_GOT] = 0x1680508
        _, _, _, _, got_calls = mod.direct_and_got_calls(img, rel, 0x46EF710)
        self.assertNotIn((mod.CORE_FMT_WRITE_GOT, 0x1680500), got_calls)


if __name__ == "__main__":
    unittest.main()
