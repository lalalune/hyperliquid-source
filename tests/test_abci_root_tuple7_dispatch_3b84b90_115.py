"""RE-001 (#3923 / #3914): node #115 abci 7-field root-group tuple vtable dispatch (0x3b84b90, 341 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3923-abci-root-tuple7-dispatch-3b84b90"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("abci_root_tuple7_dispatch_3b84b90_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AbciRootTuple7Dispatch3b84b90Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, vrefs, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 341)
        self.assertEqual(res["raw_equal_bytes"], 318)
        self.assertEqual(res["non_relocation_bytes"], 317)
        self.assertEqual(res["equal_non_relocation_bytes"], 317)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(
            res["raw_difference_offsets"],
            [
                21, 22, 23, 24,
                56, 57, 58, 59,
                80, 81, 82, 83,
                118, 119, 120, 121,
                139, 140, 141, 142,
                329, 330, 331,
            ],
        )
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(vrefs, 1)
        self.assertEqual(rejected, 7)

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x3b84b90")
        self.assertEqual(self.doc["target"]["va_end"], "0x3b84ce5")
        self.assertEqual(self.doc["target"]["bytes"], 341)
        self.assertEqual(self.doc["target"]["fde_index"], 64297)
        self.assertEqual(self.doc["target"]["fde_va"], "0xe3ec78")
        self.assertEqual(self.doc["target"]["cie_va"], "0xca6ed8")
        self.assertIsNone(self.doc["target"]["lsda"])
        self.assertEqual(self.doc["target"]["owner_vtable_va"], "0x648ccc8")
        self.assertEqual(self.doc["target"]["owner_vtable_slot_va"], "0x648cce0")
        self.assertEqual(self.doc["target"]["owner_vtable_text_refs"], ["0x44e781e"])
        self.assertEqual(self.doc["target"]["direct_call_count"], 0)
        self.assertEqual(self.doc["target"]["tail_call_count"], 0)
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertTrue(self.doc["registered_in_byte_windows"])
        self.assertEqual(self.doc["compiled"]["body_path"], "body.hex")
        self.assertEqual(self.doc["compiled"]["body_encoding"], "hex")
        self.assertEqual(len(self.doc["external_witnesses"]), 6)
        self.assertEqual(
            [w["target_va"] for w in self.doc["external_witnesses"]],
            ["0x6488430", "0x648cbb0", "0x6488548", "0x648cbd8", "0x648cc00", "0x41ae3e0"],
        )
        readme_text = (PACKET / "README.md").read_text(encoding="utf-8")
        self.assertIn("FDE VA `0xe3ec78`", readme_text)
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
                    if w["start"] < 0x3B84CE5 and 0x3B84B90 < w["end"]:
                        found.append((w["id"], w["start"], w["end"]))
        self.assertEqual(found, [("node115-abci-boxed-seven-3b84b90", 0x3B84B90, 0x3B84CE5)])

    def test_manifest_hashes_match(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3923-abci-root-tuple7-dispatch-3b84b90/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'body.hex', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'verify.py'])
        lines = [
            ln for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(lines), 8)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
