"""RE-001 (#3906 / #3911): node #115 foundation scheduled observer initializer (0x15d86b0, 114 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3906-foundation-scheduled-observer-init-15d86b0"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("foundation_scheduled_observer_init_15d86b0_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FoundationScheduledObserverInit15d86b0Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        res, refs, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        self.assertEqual(res["bytes"], 114)
        self.assertEqual(res["raw_equal_bytes"], 98)
        self.assertEqual(res["non_relocation_bytes"], 98)
        self.assertEqual(res["equal_non_relocation_bytes"], 98)
        self.assertTrue(res["relocation_qualified"])
        self.assertEqual(
            res["raw_difference_offsets"],
            [16, 17, 18, 19, 29, 30, 31, 32, 48, 49, 50, 51, 96, 97, 98, 99],
        )
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(refs, 4)
        self.assertEqual(rejected, 7)

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x15d86b0")
        self.assertEqual(self.doc["target"]["va_end"], "0x15d8722")
        self.assertEqual(self.doc["target"]["bytes"], 114)
        self.assertEqual(self.doc["target"]["fde_index"], 3668)
        self.assertEqual(self.doc["target"]["fde_va"], "0xcbb170")
        self.assertEqual(self.doc["target"]["cie_va"], "0xca6ed8")
        self.assertIsNone(self.doc["target"]["lsda"])
        self.assertEqual(self.doc["target"]["lazylock_data_va"], "0x64f0428")
        self.assertEqual(self.doc["target"]["lazylock_got_va"], "0x64e1850")
        self.assertEqual(
            self.doc["target"]["static_got_refs"],
            ["0x15ed5fe", "0x15ed77c", "0x15ed793", "0x15ed8e2"],
        )
        self.assertEqual(self.doc["target"]["static_got_ref_count"], 4)
        self.assertEqual(self.doc["target"]["direct_call_count"], 0)
        self.assertEqual(self.doc["target"]["tail_call_count"], 0)
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertFalse(self.doc["registered_in_byte_windows"])
        self.assertEqual(self.doc["compiled"]["body_path"], "body.hex")
        self.assertEqual(self.doc["compiled"]["body_encoding"], "hex")
        self.assertEqual(len(self.doc["external_witnesses"]), 4)
        self.assertEqual(self.doc["external_witnesses"][0]["target_va"], "0x469bb4")
        self.assertEqual(self.doc["external_witnesses"][1]["target_va"], "0x4593e0")
        self.assertEqual(self.doc["external_witnesses"][2]["target_va"], "0x64e1020")
        self.assertEqual(self.doc["external_witnesses"][3]["target_va"], "0x64df508")
        readme_text = (PACKET / "README.md").read_text(encoding="utf-8")
        self.assertIn("FDE VA `0xcbb170`", readme_text)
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
                    # RE-001-i3929-small-listed-bodies registered this function later.
                    if w["start"] < 0x15D8722 and 0x15D86B0 < w["end"]:
                        self.assertEqual((w["start"], w["end"], w["component"]), (0x15D86B0, 0x15D8722, "foundation"),
                                         f"Unexpected overlap with {w.get('id')} in {fp.name}")

    def test_manifest_hashes_match(self):
        lines = [
            ln for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            import pathlib
            self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3906-foundation-scheduled-observer-init-15d86b0/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'body.hex', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/obs/Cargo.toml', 'harness/obs/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'verify.py'])
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
