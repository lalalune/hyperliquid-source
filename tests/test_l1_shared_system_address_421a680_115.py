"""RE-001 (#3914 / #3919 / #3924): node #115 l1-shared system-address predicate (0x421a680, 178 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-l1-shared-system-address-421a680"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("l1_shared_system_address_421a680_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class L1SharedSystemAddress421a680Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, callers, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 178)
        self.assertEqual(res["raw_equal_bytes"], 162)
        self.assertEqual(res["non_relocation_bytes"], 162)
        self.assertEqual(res["equal_non_relocation_bytes"], 162)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(
            res["raw_difference_offsets"],
            [13, 14, 15, 16, 21, 22, 23, 24, 131, 132, 133, 134, 154, 155, 156, 157],
        )
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(callers, 3)
        self.assertEqual(rejected, 7)

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x421a680")
        self.assertEqual(self.doc["target"]["va_end"], "0x421a732")
        self.assertEqual(self.doc["target"]["bytes"], 178)
        self.assertEqual(self.doc["target"]["fde_index"], 75781)
        self.assertEqual(self.doc["target"]["fde_va"], "0xe8adcc")
        self.assertEqual(self.doc["target"]["cie_va"], "0xca6ed8")
        self.assertIsNone(self.doc["target"]["lsda"])
        self.assertEqual(self.doc["target"]["got_slot"], "0x64e7b70")
        self.assertEqual(self.doc["target"]["got_callers"], ["0x2c352f4", "0x557975b", "0x557babb"])
        self.assertEqual(self.doc["target"]["got_call_count"], 3)
        self.assertEqual(self.doc["target"]["direct_call_count"], 0)
        self.assertEqual(self.doc["target"]["tail_call_count"], 0)
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertTrue(self.doc["registered_in_byte_windows"])
        self.assertEqual(self.doc["compiled"]["body_path"], "body.hex")
        self.assertEqual(self.doc["compiled"]["body_encoding"], "hex")
        self.assertEqual(len(self.doc["external_witnesses"]), 4)
        self.assertEqual(self.doc["external_witnesses"][0]["target_va"], "0x451390")
        self.assertEqual(self.doc["external_witnesses"][1]["target_va"], "0x450f20")
        self.assertEqual(self.doc["external_witnesses"][2]["target_va"], "0x64dfb50")
        self.assertEqual(self.doc["external_witnesses"][3]["target_va"], "0x64dfb50")
        readme_text = (PACKET / "README.md").read_text(encoding="utf-8")
        self.assertIn("FDE VA `0xe8adcc`", readme_text)
        self.assertIn("CIE 0xca6ed8", readme_text)

    def test_only_the_registered_window_overlaps(self):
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
                    if w["start"] < 0x421A732 and 0x421A680 < w["end"]:
                        found.append((w["id"], w["start"], w["end"]))
        self.assertEqual(found, [("node115-l1-shared-system-address-421a680", 0x421A680, 0x421A732)])

    def test_manifest_hashes_match(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3914-l1-shared-system-address-421a680/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'body.hex', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'verify.py'])
        lines = [
            ln for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
