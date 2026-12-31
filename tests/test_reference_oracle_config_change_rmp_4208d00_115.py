"""RE-007: node #115 ReferenceOracleConfigChange::serialize MessagePack writer (0x4208d00, 1281 B)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-reference-oracle-config-change-rmp-4208d00"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("ref_oracle_config_change_4208d00_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ReferenceOracleConfigChangeRmp4208d00Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass_offline(self):
        res, callers, rejected = self.verifier.verify(rebuild=False, controls=True, offline=True, quiet=True)
        self.assertEqual(res["bytes"], 1281)
        self.assertEqual(res["non_relocation_bytes"], 1181)
        self.assertEqual(res["equal_non_relocation_bytes"], 1181)
        self.assertEqual(res["raw_equal_bytes"], 1188)
        self.assertTrue(res["relocation_qualified"])
        self.assertTrue(res["cfa_equal"])
        self.assertTrue(res["no_lsda"])
        self.assertTrue(res["jump_table_equal"])
        self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(callers, 1)
        self.assertEqual(rejected, 8)

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["component"], "risk")
        self.assertEqual(self.doc["credit"], "first-party")
        self.assertEqual(self.doc["target"]["sha256"], DIGEST)
        self.assertEqual(self.doc["target"]["va_start"], "0x4208d00")
        self.assertEqual(self.doc["target"]["va_end"], "0x4209201")
        self.assertEqual(self.doc["target"]["bytes"], 1281)
        self.assertEqual(self.doc["target"]["fde_index"], 44003)
        self.assertEqual(self.doc["target"]["fde_va"], "0xe894ec")
        self.assertEqual(self.doc["target"]["cie_va"], "0xca6ed8")
        self.assertIsNone(self.doc["target"]["lsda"])
        self.assertEqual(self.doc["target"]["direct_callers"], ["0x4136bc8"])
        self.assertEqual(self.doc["target"]["jump_table_targets"], [0xC1, 0x101, 0xCA, 0xD3])
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertTrue(self.doc["cfa_equal"])
        self.assertTrue(self.doc["no_lsda"])
        self.assertFalse(self.doc["registered_in_byte_windows"])
        self.assertTrue(self.doc["build"]["forbid_unsafe_code"])
        self.assertFalse(self.doc["build"]["layout_py"])
        self.assertFalse(self.doc["build"]["ir_edits"])
        self.assertFalse(self.doc["build"]["copied_vendor_crates_committed"])
        self.assertIn("serialize_f64", self.doc["build"]["codegen_context_control"])
        self.assertEqual(self.doc["compiled"]["body_path"], "body.hex")
        self.assertEqual(self.doc["compiled"]["body_encoding"], "hex")
        self.assertFalse(self.doc["compiled"]["has_lsda"])
        self.assertEqual(len(self.doc["compiled"]["relocations"]), 25)

    def test_no_other_window_overlaps(self):
        cov = json.loads((ROOT / "research/catalogue/byte-coverage.json").read_bytes())
        overlaps = [
            w["id"] for w in cov.get("windows", [])
            if w.get("target") == "node115"
            and (w["start"], w["end"]) != (0x4208D00, 0x4209201)
            and w["start"] < 0x4209201
            and 0x4208D00 < w["end"]
        ]
        self.assertEqual(overlaps, [])

    def test_manifest_hashes_and_completeness(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-reference-oracle-config-change-rmp-4208d00/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'body.hex', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml.in', 'harness/src/main.rs', 'offline.log', 'verify.py'])
        lines = [
            ln for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        listed = set()
        for line in lines:
            want, rel = line.split("  ", 1)
            listed.add(rel)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")
        actual = {
            str(p.relative_to(PACKET))
            for p in PACKET.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        }
        self.assertEqual(listed, actual)

    def test_live_hl_node_when_present(self):
        if self.verifier.find_hl_node() is None:
            self.skipTest("hl-node 115 binary not present locally")
        res, callers, rejected = self.verifier.verify(rebuild=False, controls=True, offline=False, quiet=True)
        self.assertEqual(res["equal_non_relocation_bytes"], 1181)
        self.assertEqual(callers, 1)
        self.assertEqual(rejected, 8)


if __name__ == "__main__":
    unittest.main()
