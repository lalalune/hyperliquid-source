"""Unit tests and fail-closed controls for RE-002 #11364 W4-5d multi-component unwind closure."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-w4d-closure"
SWEEP_REL = "research/work-items/RE-002-i11364-unwind-sweep-w4d-closure/results.tsv"
TARGET = ROOT / "artifacts/node/115/hl-node"
EXCLUDED_PRIOR_PRS = {
    # PR #65099 (9 VAs)
    0x229b520, 0x22b38a0, 0x38c0510, 0x38e5d00, 0x3f10ac0,
    0x3fbb420, 0x421b2e0, 0x447f950, 0x567a810,
    # PR #66583 / W4-5b (21 VAs)
    0x23446c0, 0x234b000, 0x2357a10, 0x2375e90, 0x273f660,
    0x294af20, 0x294bd80, 0x2a83ae0, 0x2a88650, 0x2a918f0,
    0x2cc00c0, 0x3c31160, 0x3db7110, 0x3dc5dd0, 0x4d603d0,
    0x5b70590, 0x5b7fca0, 0x5b845f0, 0x5b90e10, 0x5b96cd0,
    0x5ba4680,
    # PR #66786 / W4-5c (20 VAs)
    0x2bba100, 0x2c6a640, 0x2c6b3b0, 0x2d27720, 0x3c41fd0,
    0x42044d0, 0x44889f0, 0x5378220, 0x548f430, 0x55f7090,
    0x55f7e00, 0x55f8b70, 0x55f9290, 0x58f4c70, 0x58f5060,
    0x58f5450, 0x58f5840, 0x5a090d0, 0x5a0b300, 0x5a0b6e0,
}


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class UnwindSweepW4dClosure115Tests(unittest.TestCase):
    def test_manifest_sha256_covers_packet(self):
        manifest = PKT / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file(), f"missing {manifest}")
        rows = [
            line.strip().split("  ", 1)
            for line in manifest.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(rows), 5)
        for want, name in rows:
            got = hashlib.sha256((PKT / name).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"digest mismatch for {PKT.name}/{name}")
        files = {
            p.relative_to(PKT).as_posix()
            for p in sorted(PKT.rglob("*"))
            if p.is_file() and "__pycache__" not in p.parts
        }
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})

    def test_zero_overlap_with_prior_open_prs(self):
        doc = json.loads((PKT / "records.json").read_text(encoding="utf-8"))
        starts = {int(r["start"], 16) for r in doc["records"]}
        self.assertEqual(len(starts), 20)
        self.assertEqual(starts & EXCLUDED_PRIOR_PRS, set())

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_verify_self_test_and_controls(self):
        mod = _load("w4d_unwind_closure_verify", PKT / "verify.py")
        mod.verify(self_test=True)

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_unwind_registry_auto_imports_all_20_records(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import unwind_compare_115 as uc
        import unwind_registry as ur

        doc = json.loads((PKT / "records.json").read_text(encoding="utf-8"))
        rows = doc["records"]
        self.assertEqual(len(rows), 20)

        target = uc.load_target()
        before = ur.import_ledgers(target, ROOT, exclude=(SWEEP_REL,))
        after = ur.import_ledgers(target, ROOT)

        added = 0
        for r in rows:
            va = int(r["start"], 16)
            self.assertNotIn(va, before, f"{r['start']} was unexpectedly already present before W4-5d")
            self.assertIn(va, after, f"{r['start']} was not covered in unwind_registry")
            rec = after[va]
            self.assertEqual(rec["result"], r["result"], f"{r['start']} verdict mismatch")
            self.assertEqual(rec["record"], r["record"], f"{r['start']} digest mismatch")
            self.assertEqual(rec["evidence"], SWEEP_REL, f"{r['start']} evidence mismatch")
            added += 1
        self.assertEqual(len(after) - len(before), 20)
        self.assertEqual(added, 20)


if __name__ == "__main__":
    unittest.main()
