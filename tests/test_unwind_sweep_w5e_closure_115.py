"""Unit tests and fail-closed controls for RE-002 #11364 W5e multi-component FP unwind closure."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-w5e-closure"
SWEEP_REL = "research/work-items/RE-002-i11364-unwind-sweep-w5e-closure/results.tsv"
TARGET = ROOT / "artifacts/node/115/hl-node"

# All 383 VAs in open/consolidated FP unwind PRs: #65099 (9), #66583 (21), #67430 (21),
# #67438 (14 w4f + 24 W5 + 74 W5b + 90 W5c + 118 W5d = 320), #67726 (8), #62988 (4).
EXCLUDED_OPEN_AND_STAGED_PRS = {
    0x14ca350, 0x1506c80, 0x1534ff0, 0x1549610, 0x1551df0,
    0x15642f0, 0x1569a60, 0x15d86b0, 0x15da930, 0x15dbd20,
    0x15dcde0, 0x17deff0, 0x17ef280, 0x1850600, 0x1adb670,
    0x1b68ce0, 0x1ecbce0, 0x1f18c40, 0x1f4b070, 0x1f71600,
    0x21cded0, 0x21cea90, 0x229b520, 0x22b38a0, 0x22e6180,
    0x22e7620, 0x22e7ad0, 0x22e81c0, 0x22ebc70, 0x22efa60,
    0x22efec0, 0x22f22a0, 0x230bc90, 0x2322cb0, 0x233c1b0,
    0x233c970, 0x23446c0, 0x2346ea0, 0x234b000, 0x2357a10,
    0x235a050, 0x2375e90, 0x239e4b0, 0x23def70, 0x23df070,
    0x23e0a30, 0x23e3680, 0x23f9980, 0x23f9df0, 0x23fa1f0,
    0x23fa660, 0x23faa60, 0x23fac20, 0x23fdb60, 0x241e4b0,
    0x241e670, 0x241f050, 0x241f9e0, 0x2421da0, 0x2427350,
    0x242cd80, 0x25d5950, 0x25d5e70, 0x25d63c0, 0x26a8e10,
    0x26b6d70, 0x26d4570, 0x2703230, 0x273f660, 0x2754e50,
    0x27568f0, 0x275abc0, 0x2761c40, 0x2761cd0, 0x2761fe0,
    0x276e270, 0x27f7890, 0x283b5b0, 0x285c7e0, 0x28ac490,
    0x28aced0, 0x28ad910, 0x28aeac0, 0x28b2f10, 0x2925b40,
    0x2928d10, 0x294af20, 0x294bd80, 0x2967b00, 0x2a50930,
    0x2a83ae0, 0x2a88650, 0x2a890d0, 0x2a918f0, 0x2a998b0,
    0x2aa1170, 0x2aa59f0, 0x2aa7750, 0x2ac07c0, 0x2ae6d70,
    0x2b47620, 0x2b4f3c0, 0x2b528f0, 0x2badf50, 0x2bcbbf0,
    0x2bce570, 0x2c21ec0, 0x2c2e230, 0x2c3cb80, 0x2c3cf30,
    0x2c56a80, 0x2c5d0f0, 0x2c60f60, 0x2c6c800, 0x2c6f290,
    0x2c80670, 0x2c8d400, 0x2cb2570, 0x2cc00c0, 0x2cfb930,
    0x2d13840, 0x2d13930, 0x2d1ce30, 0x2d1ea60, 0x2d22e00,
    0x2d31530, 0x2d319c0, 0x2d34a60, 0x2d34fc0, 0x2d35520,
    0x2d357d0, 0x2d49a20, 0x2db01c0, 0x2db0900, 0x2db4d10,
    0x2dca280, 0x2dca860, 0x2dceaf0, 0x2ed2e40, 0x3671c00,
    0x3673480, 0x3689150, 0x368c5b0, 0x36a1330, 0x36b1600,
    0x36b3f80, 0x36c5a80, 0x37bf830, 0x37c0740, 0x38b3270,
    0x38b3500, 0x38ba5d0, 0x38bc000, 0x38c0510, 0x38cef40,
    0x38cf3b0, 0x38cf7b0, 0x38cf970, 0x38cfd70, 0x38d01e0,
    0x38de120, 0x38e5d00, 0x3bcbb10, 0x3be8990, 0x3c02d40,
    0x3c0ad30, 0x3c0af60, 0x3c31160, 0x3c434c0, 0x3c466b0,
    0x3cf7320, 0x3d38680, 0x3d6c090, 0x3d6dc40, 0x3d73f20,
    0x3d973d0, 0x3da5ac0, 0x3da6cd0, 0x3db4e40, 0x3db7110,
    0x3dc5dd0, 0x3dcee80, 0x3f0e380, 0x3f0e460, 0x3f0ed80,
    0x3f10ac0, 0x3fbb420, 0x3fda730, 0x3fea760, 0x4008df0,
    0x4018390, 0x4029300, 0x402b240, 0x4035850, 0x403fd60,
    0x4041a60, 0x404db80, 0x40c3180, 0x40cc700, 0x40da1f0,
    0x40ead90, 0x4105ad0, 0x411e5d0, 0x415a7e0, 0x421b2e0,
    0x4228310, 0x430a340, 0x4351a50, 0x4353610, 0x4469de0,
    0x447e810, 0x447f950, 0x4487db0, 0x448e3b0, 0x4491460,
    0x4497070, 0x44d9060, 0x44dcd90, 0x4550060, 0x469bca0,
    0x46e7ec0, 0x4700820, 0x4701c90, 0x470a6a0, 0x470f750,
    0x480e170, 0x4824bc0, 0x4827e70, 0x483a970, 0x4847190,
    0x4848f70, 0x4d54eb0, 0x4d56400, 0x4d56560, 0x4d566f0,
    0x4d56a00, 0x4d603d0, 0x4d99510, 0x4d9aa20, 0x4d9d3b0,
    0x4da6910, 0x4dbfbb0, 0x4dc0ac0, 0x4dc9ba0, 0x4ddc860,
    0x4ddcae0, 0x4dde1c0, 0x4dde9a0, 0x4dded40, 0x4de0910,
    0x4de2e00, 0x4e2a7a0, 0x4ecf2c0, 0x4ed9090, 0x4edcf20,
    0x4facd10, 0x4fb98f0, 0x4fba2f0, 0x4fbbf50, 0x4fbd920,
    0x4fc2f30, 0x50bb630, 0x50bd800, 0x50bdcd0, 0x50be0f0,
    0x50be510, 0x50e1ef0, 0x50e4180, 0x510e650, 0x5184a30,
    0x5187640, 0x5187ac0, 0x51fc8f0, 0x52076d0, 0x520cd30,
    0x5343700, 0x53485b0, 0x5348950, 0x5373ab0, 0x5376540,
    0x5376f80, 0x537aa60, 0x537b870, 0x543d2b0, 0x5483f50,
    0x5490540, 0x54905d0, 0x556caa0, 0x556d0b0, 0x5575680,
    0x5575f60, 0x5598040, 0x559c760, 0x559cd60, 0x559d110,
    0x559ff80, 0x55a01a0, 0x55cb0a0, 0x55cb3d0, 0x55d4420,
    0x55daa20, 0x55dde10, 0x55de450, 0x5637af0, 0x564b740,
    0x564bc00, 0x567a810, 0x567c830, 0x579c740, 0x57e69b0,
    0x57e77f0, 0x58e74c0, 0x58e8970, 0x58ef290, 0x58ef4f0,
    0x58f40f0, 0x59160a0, 0x5916810, 0x5916b60, 0x5917360,
    0x59176b0, 0x5917cd0, 0x5919540, 0x5919660, 0x5938fc0,
    0x593a150, 0x5940ce0, 0x5941950, 0x5944c30, 0x59ff1e0,
    0x59ff3a0, 0x5a04e40, 0x5a06600, 0x5a10250, 0x5a10560,
    0x5a10db0, 0x5a110a0, 0x5a11390, 0x5a11680, 0x5a11970,
    0x5a11b80, 0x5a15290, 0x5a15720, 0x5a15bb0, 0x5a16040,
    0x5a164d0, 0x5a16b10, 0x5a17150, 0x5a17790, 0x5a1bcb0,
    0x5a1c210, 0x5a1c770, 0x5a1ccd0, 0x5a1d230, 0x5a1d500,
    0x5a2b210, 0x5a31270, 0x5a329e0, 0x5a4a630, 0x5a6d390,
    0x5a70660, 0x5aa9710, 0x5aa9850, 0x5aaa630, 0x5aaa740,
    0x5aaa810, 0x5aaab70, 0x5aaac40, 0x5b3fd50, 0x5b70590,
    0x5b7a610, 0x5b7fca0, 0x5b845f0, 0x5b87d90, 0x5b8fed0,
    0x5b90e10, 0x5b93830, 0x5b96cd0, 0x5b9b0f0, 0x5b9c890,
    0x5b9d2b0, 0x5ba37b0, 0x5ba4680,
}


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class UnwindSweepW5eClosure115Tests(unittest.TestCase):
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
        self.assertEqual(len(starts), 85)
        self.assertEqual(starts & EXCLUDED_OPEN_AND_STAGED_PRS, set())

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_verify_self_test_and_controls(self):
        mod = _load("w5e_unwind_closure_verify", PKT / "verify.py")
        mod.verify(self_test=True)

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_unwind_registry_auto_imports_all_85_records(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import unwind_compare_115 as uc
        import unwind_registry as ur

        doc = json.loads((PKT / "records.json").read_text(encoding="utf-8"))
        rows = doc["records"]
        self.assertEqual(len(rows), 85)

        target = uc.load_target()
        before = ur.import_ledgers(target, ROOT, exclude=(SWEEP_REL,))
        after = ur.import_ledgers(target, ROOT)

        added = 0
        for r in rows:
            va = int(r["start"], 16)
            self.assertNotIn(va, before, f"{r['start']} was unexpectedly already present before W5e")
            self.assertIn(va, after, f"{r['start']} was not covered in unwind_registry")
            rec = after[va]
            self.assertEqual(rec["result"], r["result"], f"{r['start']} verdict mismatch")
            self.assertEqual(rec["record"], r["record"], f"{r['start']} digest mismatch")
            self.assertEqual(rec["evidence"], SWEEP_REL, f"{r['start']} evidence mismatch")
            added += 1
        self.assertEqual(len(after) - len(before), 85)
        self.assertEqual(added, 85)


if __name__ == "__main__":
    unittest.main()
