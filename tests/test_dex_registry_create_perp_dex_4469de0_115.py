"""RE-007 (#3920): node #115 dex-registry perp DEX creation (0x4469de0..0x446a859, 2,681 B)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-dex-registry-create-perp-dex-4469de0"
SHARD = ROOT / "research/byte-windows/dex-registry-create-perp-dex-4469de0.json"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


def load_verifier():
    spec = importlib.util.spec_from_file_location("dex_create_perp_dex_4469de0_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class DexRegistryCreatePerpDex4469de0Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.V = load_verifier()
        cls.records = byte_progress.loads_evidence((PACKET / "records.json").read_text(encoding="utf-8"))
        cls.shard = byte_progress.loads_evidence(SHARD.read_text(encoding="utf-8"))

    def test_committed_match_and_controls(self):
        summary = self.V.verify(rebuild=False, controls=True, quiet=True)
        cmp_res = summary["comparison"]
        self.assertEqual(cmp_res["bytes"], 2681)
        self.assertEqual(cmp_res["raw_equal_bytes"], 2537)
        self.assertEqual(cmp_res["relocation_bytes"], 148)
        self.assertEqual(cmp_res["non_relocation_bytes"], 2533)
        self.assertEqual(cmp_res["equal_non_relocation_bytes"], 2533)
        self.assertEqual(cmp_res["non_relocation_difference_offsets"], [])
        self.assertTrue(cmp_res["relocation_qualified"])
        self.assertEqual(summary["relocations_bound"], 37)
        self.assertEqual(summary["inbound_callers_verified"], 6)
        self.assertEqual(summary["unwind_result"], "result equal")
        self.assertEqual(summary["controls"]["non_reloc_single_byte_flips_rejected"], 2533)
        self.assertEqual(summary["controls"]["structural_controls_rejected"], 13)

    def test_source_hygiene(self):
        main_rs = (PACKET / "probe/create_perp_dex.rs").read_text(encoding="utf-8")
        self.assertIn("#![forbid(unsafe_code)]", main_rs)
        for rel in ("probe/create_perp_dex.rs", "probe/support.rs"):
            txt = (PACKET / rel).read_text(encoding="utf-8")
            self.assertNotIn("asm!", txt)
            self.assertNotIn("global_asm!", txt)

    def test_manifest_covers_every_committed_packet_file(self):
        manifest_path = PACKET / "MANIFEST.sha256"
        lines = [
            ln for ln in manifest_path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        listed = {}
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertNotIn(rel, listed, f"Duplicate manifest entry: {rel}")
            target = PACKET / rel
            self.assertTrue(target.is_file(), f"Missing manifest file: {rel}")
            got = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(got, want, f"SHA-256 mismatch for {rel}")
            listed[rel] = want

        actual = {
            p.relative_to(PACKET).as_posix()
            for p in sorted(PACKET.rglob("*"))
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        }
        self.assertEqual(set(listed), actual, "MANIFEST.sha256 must cover 100% of packet files")

    def test_shard_registry_and_honest_gate_state(self):
        self.assertEqual(self.shard["schema_version"], 1)
        self.assertEqual(len(self.shard["windows"]), 1)
        win = self.shard["windows"][0]
        self.assertEqual(win["id"], "node115-fp-dexreg-create-perp-dex-4469de0")
        self.assertEqual(win["component"], "dex-registry")
        self.assertEqual(win["target"], "node115")
        self.assertEqual((win["start"], win["end"]), (0x4469DE0, 0x446A859))
        self.assertEqual(win["target_body_sha256"], self.V.EXPECTED_TARGET_BODY_SHA256)

        reg = byte_progress.load_registry(ROOT)
        matches = [w for w in reg["windows"] if w["id"] == win["id"]]
        self.assertEqual(len(matches), 1)
        overlaps = [
            w["id"]
            for w in reg["windows"]
            if w.get("target") == "node115"
            and w["id"] != win["id"]
            and w["start"] < 0x446A859
            and 0x4469DE0 < w["end"]
        ]
        self.assertEqual(overlaps, [])

        # Confirm dex-registry identity gate remains false
        progress = json.loads((ROOT / "research/progress.json").read_text(encoding="utf-8"))
        self.assertFalse(progress["components"]["dex-registry"]["gates"]["identity"])


if __name__ == "__main__":
    unittest.main()
