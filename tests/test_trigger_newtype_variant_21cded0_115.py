"""RE-001 (#3929 / #3923 / #3924 / #3912 / #3906): node #115 trigger-order newtype-variant deserializer (0x21cded0, 435 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3929-trigger-newtype-variant-21cded0"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("trigger_newtype_variant_21cded0_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TriggerNewtypeVariant21CDED0Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, callers, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 435)
        self.assertEqual(res["raw_equal_bytes"], 401)
        self.assertEqual(res["non_relocation_bytes"], 399)
        self.assertEqual(res["equal_non_relocation_bytes"], 399)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(callers, 1)
        self.assertEqual(rejected, 7)

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x21cded0")
        self.assertEqual(self.doc["target"]["va_end"], "0x21ce083")
        self.assertEqual(self.doc["target"]["bytes"], 435)
        self.assertEqual(self.doc["target"]["fde_index"], 15296)
        self.assertEqual(self.doc["target"]["fde_va"], "0xcee620")
        self.assertEqual(self.doc["target"]["cie_va"], "0xca6ed8")
        self.assertIsNone(self.doc["target"]["lsda"])
        self.assertEqual(self.doc["target"]["direct_call_sites"], ["0x1ff362c"])
        self.assertEqual(self.doc["target"]["direct_call_count"], 1)
        self.assertEqual(self.doc["target"]["tail_call_count"], 0)
        self.assertEqual(self.doc["target"]["rela_dyn_ref_count"], 0)
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertFalse(self.doc["registered_in_byte_windows"])
        self.assertEqual(self.doc["compiled"]["body_path"], "body.hex")
        self.assertEqual(self.doc["compiled"]["body_encoding"], "hex")
        self.assertEqual(len(self.doc["external_witnesses"]), 9)
        self.assertEqual(
            [w["target_va"] for w in self.doc["external_witnesses"]],
            ['0x2104720', '0x64e4d00', '0x18bdbb0', '0x642aea8', '0x64278d8', '0x64dfed0', '0x2d49fb0', '0x44f07a', '0x18be120'],
        )
        readme_text = (PACKET / "README.md").read_text(encoding="utf-8")
        self.assertIn("FDE VA `0xcee620`", readme_text)
        self.assertIn("CIE 0xca6ed8", readme_text)

    def test_no_overlap_with_byte_windows(self):
        paths = []
        bw_main = ROOT / "research/byte-windows.json"
        if bw_main.is_file():
            paths.append(bw_main)
        bw_dir = ROOT / "research/byte-windows"
        if bw_dir.is_dir():
            paths.extend(sorted(bw_dir.glob("*.json")))
        for fp in paths:
            doc = json.loads(fp.read_text(encoding="utf-8"))
            wins = doc.get("windows", []) if isinstance(doc, dict) else (doc if isinstance(doc, list) else [])
            for w in wins:
                if isinstance(w, dict) and w.get("target") == "node115" and "start" in w and "end" in w:
                    self.assertFalse(
                        w["start"] < 35446915 and 35446480 < w["end"],
                        f"Unexpected overlap with {w.get('id')} in {fp.name}",
                    )

    def test_manifest_hashes_match(self):
        lines = [
            ln for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertEqual({ln.split(None, 1)[1].strip().lstrip("*") for ln in lines if ln.strip()}, {'README.md', 'body.hex', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/ext/Cargo.toml', 'harness/ext/src/lib.rs', 'harness/src/lib.rs', 'offline.log', 'verify.py'})
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
