"""Node #115 token name check at 0x4308890."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-token-name-4308890"
SPEC = importlib.util.spec_from_file_location("token_name_4308890_verify", PACKET / "verify.py")
V = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)
DOC = json.loads((PACKET / "evidence.json").read_text())


class TokenNameTest(unittest.TestCase):
    def test_comparison_and_controls(self):
        result, rejected = V.verify(controls=True, quiet=True)
        self.assertEqual(rejected, 2233)
        self.assertEqual((result["bytes"], result["raw_equal_bytes"]), (543, 535))
        self.assertEqual((result["non_relocation_bytes"], result["equal_non_relocation_bytes"]), (535, 535))
        self.assertEqual(result["non_relocation_difference_offsets"], [])
        self.assertEqual(result["raw_difference_offsets"], [*range(0x215, 0x219), *range(0x21B, 0x21F)])
        self.assertTrue(result["relocation_qualified"])

    def test_target_record(self):
        target = DOC["target"]
        self.assertEqual(target["sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual((target["va_start"], target["va_end"], target["bytes"]), ("0x4308890", "0x4308aaf", 543))
        self.assertEqual((target["fde_index"], target["fde_va"], target["cie_va"]), (76746, "0xe98530", "0xca6ed8"))
        self.assertIsNone(target["lsda"])
        self.assertEqual((len(target["got_call_sites"]), target["direct_calls"]), (14, []))
        self.assertFalse(DOC["registered_in_byte_windows"])

    def test_object_record(self):
        compiled = DOC["compiled"]
        self.assertEqual([(r["offset"], r["kind"]) for r in compiled["relocations"]], [(0x215, 2), (0x21B, 9)])
        self.assertEqual(compiled["panic_location"], DOC["target"]["panic_location"])
        self.assertEqual(compiled["cfa_ops"], DOC["target"]["cfa_ops"])
        self.assertFalse(compiled["has_lsda"])
        self.assertEqual(hashlib.sha256(V.read_body_hex(PACKET / "body.hex")).hexdigest(), compiled["body_sha256"])

    def test_offline_does_not_open_elf(self):
        with patch.object(V, "resolve_target_binary", side_effect=AssertionError):
            V.verify(mode="offline", quiet=True)

    def test_live_requires_elf(self):
        with patch.object(V, "resolve_target_binary", return_value=None):
            with self.assertRaisesRegex(ValueError, "missing node"):
                V.verify(mode="live", quiet=True)

    def test_source_forbids_unsafe(self):
        source = (PACKET / "harness/src/main.rs").read_text()
        self.assertTrue(source.startswith("#![forbid(unsafe_code)]\n"))
        self.assertEqual((PACKET / "harness/Cargo.lock").read_text().count("[[package]]"), 1)

    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob("*")
                 if p.is_file() and "target" not in p.relative_to(PACKET).parts and "__pycache__" not in p.parts}
        self.assertEqual({line.split(maxsplit=1)[1] for line in lines}, files - {"MANIFEST.sha256"})
        for line in lines:
            digest, path = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / path).read_bytes()).hexdigest(), digest)


if __name__ == "__main__":
    unittest.main()
