"""Unit tests and fail-closed controls for RE-002 #11364 W5c multi-component FP unwind closure."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-w5c-closure"
SWEEP_REL = "research/work-items/RE-002-i11364-unwind-sweep-w5c-closure/results.tsv"
TARGET = ROOT / "artifacts/node/115/hl-node"

# All 175 VAs in open/staged unwind PRs: #65099 (9), #66583 (21), #67430 (21),
# #67438 (14), #67726 (8), #62988 (4), staged W5 06b87fab0 (24), and staged W5b c4e0a03a6 (74).
EXCLUDED_OPEN_AND_STAGED_PRS = {
    0x14ca350, 0x1534ff0, 0x1549610, 0x15642f0, 0x1569a60,
    0x21cded0, 0x21cea90, 0x229b520, 0x22b38a0, 0x22e6180,
    0x22ebc70, 0x230bc90, 0x2322cb0, 0x23446c0, 0x234b000,
    0x2357a10, 0x2375e90, 0x23f9980, 0x23f9df0, 0x23fa1f0,
    0x23fa660, 0x23faa60, 0x23fac20, 0x25d5950, 0x2703230,
    0x273f660, 0x276e270, 0x28ad910, 0x28aeac0, 0x28b2f10,
    0x2925b40, 0x2928d10, 0x294af20, 0x294bd80, 0x2967b00,
    0x2a83ae0, 0x2a88650, 0x2a918f0, 0x2a998b0, 0x2cc00c0,
    0x2cfb930, 0x2d31530, 0x2d319c0, 0x2d34a60, 0x2d34fc0,
    0x2d35520, 0x2ed2e40, 0x3671c00, 0x3673480, 0x3689150,
    0x368c5b0, 0x36a1330, 0x37bf830, 0x37c0740, 0x38c0510,
    0x38cef40, 0x38cf3b0, 0x38cf7b0, 0x38cf970, 0x38cfd70,
    0x38d01e0, 0x38e5d00, 0x3c31160, 0x3c434c0, 0x3c466b0,
    0x3d6c090, 0x3d6dc40, 0x3d73f20, 0x3d973d0, 0x3da5ac0,
    0x3da6cd0, 0x3db7110, 0x3dc5dd0, 0x3dcee80, 0x3f0e380,
    0x3f0e460, 0x3f10ac0, 0x3fbb420, 0x3fda730, 0x3fea760,
    0x4008df0, 0x4018390, 0x4029300, 0x402b240, 0x4035850,
    0x403fd60, 0x4041a60, 0x404db80, 0x40c3180, 0x40cc700,
    0x40da1f0, 0x40ead90, 0x4105ad0, 0x411e5d0, 0x415a7e0,
    0x421b2e0, 0x4228310, 0x430a340, 0x4351a50, 0x4353610,
    0x4469de0, 0x447f950, 0x4550060, 0x46e7ec0, 0x480e170,
    0x4d54eb0, 0x4d56400, 0x4d56560, 0x4d603d0, 0x4e2a7a0,
    0x4facd10, 0x50bb630, 0x50bd800, 0x520cd30, 0x53485b0,
    0x5348950, 0x5373ab0, 0x537aa60, 0x537b870, 0x543d2b0,
    0x5483f50, 0x5575680, 0x5575f60, 0x5598040, 0x559cd60,
    0x559d110, 0x5637af0, 0x564b740, 0x564bc00, 0x567a810,
    0x579c740, 0x57e69b0, 0x57e77f0, 0x58f40f0, 0x59160a0,
    0x5916810, 0x5916b60, 0x5917360, 0x59176b0, 0x5917cd0,
    0x5938fc0, 0x593a150, 0x5a04e40, 0x5a06600, 0x5a10db0,
    0x5a110a0, 0x5a11390, 0x5a11680, 0x5a15290, 0x5a15720,
    0x5a15bb0, 0x5a16040, 0x5a164d0, 0x5a16b10, 0x5a17150,
    0x5a17790, 0x5a1bcb0, 0x5a1c210, 0x5a1c770, 0x5a1ccd0,
    0x5a2b210, 0x5a4a630, 0x5a6d390, 0x5a70660, 0x5b70590,
    0x5b7fca0, 0x5b845f0, 0x5b8fed0, 0x5b90e10, 0x5b93830,
    0x5b96cd0, 0x5b9b0f0, 0x5b9d2b0, 0x5ba37b0, 0x5ba4680,
}


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class UnwindSweepW5cClosure115Tests(unittest.TestCase):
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
            for p in PKT.rglob("*")
            if p.is_file() and "__pycache__" not in p.parts
        }
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})

    def test_zero_overlap_with_open_and_staged_prs(self):
        doc = json.loads((PKT / "records.json").read_text(encoding="utf-8"))
        starts = {int(r["start"], 16) for r in doc["records"]}
        self.assertEqual(len(starts), 90)
        self.assertEqual(starts & EXCLUDED_OPEN_AND_STAGED_PRS, set())

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_verify_self_test_and_controls(self):
        mod = _load("w5c_unwind_closure_verify", PKT / "verify.py")
        mod.verify(self_test=True)

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_unwind_registry_auto_imports_all_90_records(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import unwind_compare_115 as uc
        import unwind_registry as ur

        doc = json.loads((PKT / "records.json").read_text(encoding="utf-8"))
        rows = doc["records"]
        self.assertEqual(len(rows), 90)

        target = uc.load_target()
        before = ur.import_ledgers(target, ROOT, exclude=(SWEEP_REL,))
        after = ur.import_ledgers(target, ROOT)

        added = 0
        for r in rows:
            va = int(r["start"], 16)
            self.assertNotIn(va, before, f"{r['start']} was unexpectedly already present before W5c")
            self.assertIn(va, after, f"{r['start']} was not covered in unwind_registry")
            rec = after[va]
            self.assertEqual(rec["result"], r["result"], f"{r['start']} verdict mismatch")
            self.assertEqual(rec["record"], r["record"], f"{r['start']} digest mismatch")
            self.assertEqual(rec["evidence"], SWEEP_REL, f"{r['start']} evidence mismatch")
            added += 1
        self.assertEqual(len(after) - len(before), 90)
        self.assertEqual(added, 90)


if __name__ == "__main__":
    unittest.main()
