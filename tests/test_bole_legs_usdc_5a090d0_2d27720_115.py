"""RE-001: node #115 BoLe per-side leg USDC summation twins (0x5a090d0 + 0x2d27720, 2x856 = 1,712 B)."""
import hashlib
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-bole-legs-usdc-5a090d0-2d27720"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_verifier():
    spec = importlib.util.spec_from_file_location("bole_legs_usdc_5a090d0_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class BoleLegsUsdc5a090d0TwinTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()
        cls.doc = json.loads((PACKET / "evidence.json").read_text(encoding="utf-8"))

    def test_verifier_and_controls_pass(self):
        results, callers, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
        for key in ("primary_5a090d0", "twin_2d27720"):
            res = results[key]
            self.assertEqual(res["bytes"], 856)
            self.assertEqual(res["non_relocation_bytes"], 816)
            self.assertEqual(res["equal_non_relocation_bytes"], 816)
            self.assertTrue(res["relocation_qualified"])
            self.assertEqual(res["non_relocation_difference_offsets"], [])
        self.assertEqual(callers, 3)
        self.assertGreaterEqual(rejected, 10)

    def test_lfs_pointer_guard_falls_back_to_offline(self):
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "hl-node"
            fake.write_text("version https://git-lfs.github.com/spec/v1\n", encoding="utf-8")
            old = os.environ.get("HL_NODE_115_BIN")
            try:
                os.environ["HL_NODE_115_BIN"] = str(fake)
                self.assertIsNone(self.verifier.resolve_target_binary())
                results, callers, rejected = self.verifier.verify(rebuild=False, controls=True, quiet=True)
                self.assertEqual(callers, 3)
                self.assertEqual(rejected, 10)
                self.assertTrue(results["primary_5a090d0"]["relocation_qualified"])
                self.assertTrue(results["twin_2d27720"]["relocation_qualified"])
            finally:
                if old is None:
                    os.environ.pop("HL_NODE_115_BIN", None)
                else:
                    os.environ["HL_NODE_115_BIN"] = old

    def test_target_identity_and_honest_scope(self):
        self.assertEqual(self.doc["target_binary"]["sha256"], DIGEST)
        self.assertEqual(self.doc["total_matched_bytes"], 1712)
        t0, t1 = self.doc["targets"]
        self.assertEqual((t0["va_start"], t0["va_end"], t0["fde_index"], t0["lsda"]), ("0x5a090d0", "0x5a09428", 116391, None))
        self.assertEqual((t1["va_start"], t1["va_end"], t1["fde_index"], t1["lsda"]), ("0x2d27720", "0x2d27a78", 39952, None))
        self.assertTrue(self.doc["relocation_qualified"])
        self.assertTrue(self.doc["both_twins_exact"])
        self.assertFalse(self.doc["registered_in_byte_windows"])
        self.assertEqual(self.doc["compiled"]["external_crates"], 0)
        self.assertTrue(self.doc["compiled"]["forbid_unsafe_code_all_crates"])
        self.assertFalse(self.doc["compiled"]["has_lsda"])
        self.assertEqual(self.doc["compiled"]["fde_length"], 0x48)
        self.assertEqual(len(self.doc["compiled"]["relocations"]), 10)

    def test_no_other_window_overlaps(self):
        cov = json.loads((ROOT / "research/catalogue/byte-coverage.json").read_bytes())
        for start, end in ((0x5a090d0, 0x5a09428), (0x2d27720, 0x2d27a78)):
            overlaps = [
                w["id"] for w in cov.get("windows", [])
                if w.get("target") == "node115"
                and (w["start"], w["end"]) != (start, end)
                and w["start"] < end
                and start < w["end"]
            ]
            self.assertEqual(overlaps, [])

    def test_manifest_hashes_match(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-bole-legs-usdc-5a090d0-2d27720/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'body.hex', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/l1/src/qtys/Cargo.toml', 'harness/l1/src/qtys/mod.rs', 'harness/map/Cargo.toml', 'harness/map/src/lib.rs', 'harness/spot/Cargo.toml', 'harness/spot/src/lib.rs', 'offline.log', 'verify.py'])
        lines = [
            ln for ln in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(lines), 16)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")


if __name__ == "__main__":
    unittest.main()
