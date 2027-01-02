"""Static Linux x86-64 #115 JournalInner::tstore packet tests."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-journal-inner-tstore-5464420"
SPEC = importlib.util.spec_from_file_location("tstore_5464420_verify", PACKET / "verify.py")
V = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)


class JournalInnerTstore5464420(unittest.TestCase):
    def test_verifier_and_mutations(self):
        result, callers, rejected = V.verify(controls=True, quiet=True)
        self.assertTrue(result["relocation_qualified"])
        self.assertFalse(result["raw_equal"])
        self.assertEqual(result["non_relocation_difference_offsets"], [])
        self.assertEqual(result["bytes"], 919)
        self.assertEqual(result["raw_equal_bytes"], 875)
        self.assertEqual(result["non_relocation_bytes"], 875)
        self.assertEqual(result["equal_non_relocation_bytes"], 875)
        self.assertEqual(result["relocation_bytes"], 44)
        self.assertEqual((callers, rejected), (1, 929))

    def test_identity_and_scope(self):
        doc = json.loads((PACKET / "evidence.json").read_text(encoding='utf-8'))
        self.assertEqual(doc["target"]["sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        t = doc["target"]
        self.assertEqual((t["va_start"], t["va_end"], t["bytes"]), ("0x5464420", "0x54647b7", 919))
        self.assertEqual((t["fde_index"], t["fde_va"], t["cie_va"]), (106458, "0xf820b0", "0xca6ed8"))
        self.assertEqual(t["direct_callers"], ["0x4f04e4c"])
        self.assertIsNone(t["lsda"])
        self.assertTrue(doc["cfa_equal"] and doc["no_lsda"])
        self.assertFalse(doc["registered_in_byte_windows"])
        comp = doc["compiled"]
        self.assertEqual(len(comp["cfa_ops"]), 36)
        self.assertEqual([r["kind"] for r in comp["relocations"]], [4, 23, 23, 9, 2, 2, 4, 4, 4, 9, 9])
        self.assertEqual(comp["external_crates"], 0)
        self.assertEqual(comp["non_standard_llvm_args"], 0)
        harness = PACKET / "harness"
        self.assertNotIn("source =", (harness / "Cargo.lock").read_text(encoding='utf-8'))
        for src in harness.glob("*/src/*.rs"):
            self.assertTrue(src.read_text(encoding='utf-8').startswith("#![forbid(unsafe_code)]"))

    def test_lfs_pointer_and_bad_image(self):
        with tempfile.TemporaryDirectory() as td:
            node = Path(td) / "hl-node"
            with patch.dict(os.environ, HL_NODE_115_BIN=str(node), HL_TSTORE_OFFLINE="0"):
                node.write_text("version https://git-lfs.github.com/spec/v1\noid sha256:0\nsize 105896032\n", encoding='utf-8')
                self.assertIsNone(V.resolve_target_binary())
                node.write_bytes(bytes(4096))
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    V.verify(quiet=True)

    def test_silent_field_corruption_fails(self):
        doc = json.loads((PACKET / "evidence.json").read_text(encoding='utf-8'))
        src = bytes.fromhex((PACKET / "body.hex").read_text(encoding='utf-8'))
        relocs = doc["compiled"]["relocations"]
        for row in relocs:
            image = bytearray(V.linked_fields(src))
            image[row["offset"]] ^= 1
            self.assertTrue(V.compare(src, image, relocs)["relocation_qualified"])
            with self.assertRaisesRegex(ValueError, "operand"):
                V.check_bytes(src, image, relocs)

    def test_no_other_window_overlaps(self):
        catalog = json.loads((ROOT / "research/catalogue/byte-coverage.json").read_bytes())
        for group in ("windows", "extent_mismatches"):
            overlaps = [w["id"] for w in catalog[group] if w["target"] == "node115"
                        and w["start"] < 0x54647B7 and 0x5464420 < w["end"]
                        and (w["start"], w["end"]) != (0x5464420, 0x54647B7)]
            self.assertEqual(overlaps, [])

    def test_manifest(self):
        entries = (PACKET / "MANIFEST.sha256").read_text(encoding='utf-8').splitlines()
        self.assertEqual(len(entries), 11)
        for row in entries:
            digest, name = row.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
