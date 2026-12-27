"""RE-015 (#3929 / #11361): node #115 spotMeta [u64; 2] JSON serializer (0x2f01d50, 205 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-spot-meta-token-pair-2f01d50"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("info_api_spot_meta_token_pair_2f01d50_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class InfoApiSpotMetaTokenPair2f01d50Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, callers, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 205)
        self.assertEqual(res["raw_equal_bytes"], 185)
        self.assertEqual(res["non_relocation_bytes"], 185)
        self.assertEqual(res["equal_non_relocation_bytes"], 185)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(
            res["raw_difference_offsets"],
            [41, 42, 43, 44, 77, 78, 79, 80, 135, 136, 137, 138, 165, 166, 167, 168, 195, 196, 197, 198],
        )
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(callers, 1)
        self.assertEqual(rejected, 6)

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x2f01d50")
        self.assertEqual(self.doc["target"]["va_end"], "0x2f01e1d")
        self.assertEqual(self.doc["target"]["bytes"], 205)
        self.assertEqual(self.doc["target"]["fde_index"], 43325)
        self.assertIsNone(self.doc["target"]["lsda"])
        self.assertEqual(self.doc["target"]["tail_callers"], ["0x2ec331a"])
        self.assertEqual(self.doc["target"]["tail_caller_count"], 1)
        self.assertEqual(self.doc["target"]["direct_call_count"], 0)
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertTrue(self.doc["registered_in_byte_windows"])
        self.assertEqual(self.doc["compiled"]["body_path"], "body.hex")
        self.assertEqual(self.doc["compiled"]["body_encoding"], "hex")
        self.assertEqual(len(self.doc["external_witnesses"]), 5)
        self.assertEqual(self.doc["external_witnesses"][0]["target_va"], "0x2ee1ee0")
        self.assertEqual(self.doc["external_witnesses"][1]["target_va"], "0x2ee1ee0")
        self.assertEqual(self.doc["external_witnesses"][2]["target_va"], "0x2ef3770")
        self.assertEqual(self.doc["external_witnesses"][3]["target_va"], "0x2ef3770")
        self.assertEqual(self.doc["external_witnesses"][4]["target_va"], "0x2ef3770")

    def test_exactly_one_byte_window(self):
        found = []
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
                    if w["start"] < 0x2F01E1D and 0x2F01D50 < w["end"]:
                        found.append(w)
        self.assertEqual([(w["start"], w["end"]) for w in found], [(0x2F01D50, 0x2F01E1D)])
        self.assertEqual(found[0]["target_body_sha256"], self.doc["target"]["body_sha256"])

    def test_manifest_hashes_match(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-spot-meta-token-pair-2f01d50/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'body.hex', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/ser_core/Cargo.toml', 'harness/ser_core/src/lib.rs', 'harness/ser_json/Cargo.toml', 'harness/ser_json/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'verify.py'])
        lines = [
            ln for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(lines), 12)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
