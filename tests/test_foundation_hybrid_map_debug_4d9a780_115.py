"""RE-001 (#3906 / #3926 / #11390 / #3929): node #115 foundation HybridMap Debug::fmt (0x4d9a780, 325 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3906-foundation-hybrid-map-debug-4d9a780"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("foundation_hybrid_map_debug_4d9a780_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FoundationHybridMapDebug4d9a780Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, rela_refs, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 325)
        self.assertEqual(res["raw_equal_bytes"], 302)
        self.assertEqual(res["non_relocation_bytes"], 301)
        self.assertEqual(res["equal_non_relocation_bytes"], 301)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(rela_refs, 1)
        self.assertEqual(rejected, 8)

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x4d9a780")
        self.assertEqual(self.doc["target"]["va_end"], "0x4d9a8c5")
        self.assertEqual(self.doc["target"]["bytes"], 325)
        self.assertEqual(self.doc["target"]["fde_index"], 94097)
        self.assertEqual(self.doc["target"]["fde_va"], "0xf20808")
        self.assertEqual(self.doc["target"]["cie_va"], "0xca6ed8")
        self.assertIsNone(self.doc["target"]["lsda"])
        self.assertEqual(self.doc["target"]["direct_call_count"], 0)
        self.assertEqual(self.doc["target"]["tail_call_count"], 0)
        self.assertEqual(self.doc["target"]["rela_dyn_ref_count"], 1)
        self.assertEqual(self.doc["target"]["rela_dyn_slots"], ["0x64b6ad8"])
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertFalse(self.doc["registered_in_byte_windows"])
        self.assertEqual(self.doc["compiled"]["body_path"], "body.hex")
        self.assertEqual(self.doc["compiled"]["body_encoding"], "hex")
        self.assertEqual(len(self.doc["external_witnesses"]), 6)
        self.assertEqual(
            [w["target_va"] for w in self.doc["external_witnesses"]],
            ["0x46eadb", "0x50ed260", "0x46e84c", "0x46e84f", "0x6407830", "0x64df6b8"],
        )
        readme_text = (PACKET / "README.md").read_text(encoding="utf-8")
        self.assertIn("FDE VA `0xf20808`", readme_text)
        self.assertIn("CIE 0xca6ed8", readme_text)

    def test_single_registered_reference_formatter(self):
        # The independent placed body landed before this vtable packet.
        # Check the active index, including work-item shards and inline rows.
        registry = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        overlaps = []

        def collect(doc):
            for row in doc.get("windows", []):
                if (row["target"] == "node115" and row["start"] < 0x4D9A8C5
                        and 0x4D9A780 < row["end"]):
                    overlaps.append(row)

        collect(registry)
        for shard in registry["shards"]:
            collect(json.loads((ROOT / shard).read_bytes()))
        self.assertEqual([w["id"] for w in overlaps], ["node115-map104-reference-4d9a780"])
        window = overlaps[0]
        self.assertEqual((window["start"], window["end"]), (0x4D9A780, 0x4D9A8C5))
        self.assertEqual(window["target_body_sha256"], window["source"]["body_sha256"])
        self.assertEqual(window["target_body_sha256"],
                         "735e3e589b557c99765916df974ac35921045bbcafaa1dc7f3b46fa068e2f78d")

    def test_manifest_hashes_match(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3906-foundation-hybrid-map-debug-4d9a780/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'body.hex', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'verify.py'])
        lines = [
            ln for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(lines), 9)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
