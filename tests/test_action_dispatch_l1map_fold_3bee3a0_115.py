"""RE-010 (#3924 / #3919): node #115 L1Map values-fold entry (0x3bee3a0, 237 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-l1map-fold-entry-3bee3a0"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("action_l1map_fold_3bee3a0_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ActionDispatchL1MapFold3bee3a0Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, callers, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 237)
        self.assertEqual(res["raw_equal_bytes"], 233)
        self.assertEqual(res["non_relocation_bytes"], 233)
        self.assertEqual(res["equal_non_relocation_bytes"], 233)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(res["raw_difference_offsets"], [228, 229, 230, 231])
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(callers, 3)
        self.assertEqual(rejected, 6)

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x3bee3a0")
        self.assertEqual(self.doc["target"]["va_end"], "0x3bee48d")
        self.assertEqual(self.doc["target"]["bytes"], 237)
        self.assertIsNone(self.doc["target"]["lsda"])
        self.assertEqual(self.doc["target"]["got_slot"], "0x64e7eb0")
        self.assertEqual(self.doc["target"]["got_caller_count"], 3)
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertTrue(self.doc["registered_in_byte_windows"])
        self.assertEqual(len(self.doc["external_witnesses"]), 1)
        self.assertEqual(self.doc["external_witnesses"][0]["target_va"], "0x37c0340")
        self.assertEqual(self.doc["external_witnesses"][0]["width"], 4)

    def test_only_this_packet_covers_the_extent(self):
        paths = []
        bw_main = ROOT / "research/byte-windows.json"
        if bw_main.is_file():
            paths.append(bw_main)
        bw_dir = ROOT / "research/byte-windows"
        if bw_dir.is_dir():
            paths.extend(sorted(bw_dir.glob("*.json")))
        covering = []
        for fp in paths:
            doc = json.loads(fp.read_text(encoding="utf-8"))
            wins = doc.get("windows", []) if isinstance(doc, dict) else (doc if isinstance(doc, list) else [])
            for w in wins:
                if isinstance(w, dict) and w.get("target") == "node115" and "start" in w and "end" in w:
                    if w["start"] < 0x3BEE48D and 0x3BEE3A0 < w["end"]:
                        covering.append(w)
        self.assertEqual([(w["start"], w["end"]) for w in covering], [(0x3BEE3A0, 0x3BEE48D)])
        window = covering[0]
        self.assertEqual(window["target_body_sha256"], self.doc["target"]["body_sha256"])
        base = window
        while "prior_candidate" in base and (ROOT / base["source"]["path"]) != (PACKET / "body.bin"):
            base = base["prior_candidate"]
        self.assertEqual(ROOT / base["source"]["path"], PACKET / "body.bin")
        self.assertEqual(base["source"]["body_sha256"], self.doc["compiled"]["body_sha256"])

    def test_manifest_hashes_match(self):
        lines = [
            ln for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in lines if line.strip()}, {'README.md', 'body.bin', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'offline.log', 'verify.py'})
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
