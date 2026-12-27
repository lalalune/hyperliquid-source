"""RE-001 (#3908 / #3912): node #115 assets withdraw callback ctor (0x54a4470, 32 B)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
PACKET = ROOT / "research/work-items/RE-001-i3908-assets-withdraw-callback-ctor-54a4470"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("assets_withdraw_callback_ctor_54a4470_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AssetsWithdrawCallbackCtor54a4470Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, lea_refs, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 32)
        self.assertEqual(res["raw_equal_bytes"], 32)
        self.assertEqual(res["non_relocation_bytes"], 32)
        self.assertEqual(res["equal_non_relocation_bytes"], 32)
        self.assertTrue(res["raw_equal"])
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(lea_refs, 2)
        self.assertEqual(rejected, 6)

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x54a4470")
        self.assertEqual(self.doc["target"]["va_end"], "0x54a4490")
        self.assertEqual(self.doc["target"]["bytes"], 32)
        self.assertEqual(self.doc["target"]["fde_index"], 106734)
        self.assertEqual(self.doc["target"]["fde_va"], "0xf84c54")
        self.assertEqual(self.doc["target"]["cie_va"], "0xca6ed8")
        self.assertIsNone(self.doc["target"]["lsda"])
        self.assertEqual(self.doc["target"]["direct_call_count"], 0)
        self.assertEqual(self.doc["target"]["tail_call_count"], 0)
        self.assertEqual(self.doc["target"]["rela_dyn_ref_count"], 0)
        self.assertTrue(self.doc["raw_equal"])
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertFalse(self.doc["registered_in_byte_windows"])
        self.assertEqual(self.doc["compiled"]["body_path"], "body.hex")
        self.assertEqual(self.doc["compiled"]["body_encoding"], "hex")
        self.assertEqual(self.doc["compiled"]["relocations"], [])
        readme_text = (PACKET / "README.md").read_text(encoding="utf-8")
        self.assertIn("FDE VA `0xf84c54`", readme_text)
        self.assertIn("CIE 0xca6ed8", readme_text)

    def test_existing_withdraw_event_is_the_only_registration(self):
        from byte_progress import load_registry

        # The i11355 comparison owns this function. This constructor is an independent witness.
        start = 0x54A4470
        end = start + 32
        owners = [row for row in load_registry(ROOT)["windows"]
                  if row["target"] == "node115" and row["start"] < end and start < row["end"]]
        self.assertEqual(len(owners), 1)
        row = owners[0]
        self.assertEqual(row["id"], "node115-i11355-b-withdraw-event-54a4470")
        self.assertEqual((row["start"], row["end"]), (start, end))
        self.assertEqual(row["target_body_sha256"], self.doc["compiled"]["body_sha256"])
        self.assertEqual(row["source"]["body_sha256"], row["target_body_sha256"])

    def test_manifest_hashes_match(self):
        lines = [
            ln for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertEqual(len(lines), 9)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
