"""RE-007 #3920: dex-registry 0x2703230 exact match + 0x25d5950/0x50bb630 unwind closures."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-i3920-clearinghouse-fold-2703230"
SHARD_FOLD = ROOT / "research/byte-windows/dex-registry-clearinghouse-fold.json"
SHARD_SEVEN = ROOT / "research/byte-windows/seven-dex-registry-02-1226.json"
INDEX = ROOT / "research/byte-windows.json"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
import test_committed_evidence_text as ev_text  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402


class DexRegistryOpenPairTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PKT / "records.json").read_text(encoding="utf-8"))
        cls.fold_shard = json.loads(SHARD_FOLD.read_text(encoding="utf-8"))
        cls.seven_shard = json.loads(SHARD_SEVEN.read_text(encoding="utf-8"))

    def test_manifest_covers_all_packet_files(self):
        lines = (PKT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        listed = set()
        for line in lines:
            want, rel = line.split("  ", 1)
            p = PKT / rel
            self.assertTrue(p.is_file(), rel)
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), want, rel)
            listed.add(rel)
        actual = {
            p.relative_to(PKT).as_posix()
            for p in PKT.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        }
        self.assertEqual(listed, actual)

    def test_verify_check_and_self_test(self):
        r = subprocess.run(
            [sys.executable, str(PKT / "verify.py"), "--check", "--self-test"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("CHECK OK", r.stdout)
        self.assertIn("SELF-TEST OK", r.stdout)

    def test_clearinghouse_fold_exact_match_and_prior_candidate(self):
        r0 = self.rec["records"][0]
        self.assertEqual((r0["address"], r0["end"], r0["length"]), ("0x2703230", "0x27039e1", 1969))
        self.assertEqual(r0["non_relocation_differences"], 0)
        self.assertEqual(r0["relocation_count"], 25)
        self.assertEqual(r0["predicted_relocations"] + r0["target_filled_relocations"], 25)
        self.assertTrue(self.rec["dual_clean_offline_rebuild_identical"])
        self.assertEqual(r0["unwind"]["result"], "equal")
        self.assertEqual(r0["unwind"]["record"], "7e10f333833dc0bf")
        self.assertEqual((r0["unwind"]["fde_bytes"], r0["unwind"]["lsda_bytes"]), (84, 81))
        w, = self.fold_shard["windows"]
        self.assertEqual((w["start"], w["end"], w["source"]["length"]), (0x2703230, 0x27039E1, 1969))
        self.assertEqual(w["source"]["body_sha256"], r0["rebuilt_sha256"])
        self.assertEqual(w["unwind"]["result"], "equal")
        self.assertEqual(w["unwind"]["record"], "7e10f333833dc0bf")
        self.assertEqual(w["prior_candidate"]["comparison_mode"], "extent-mismatch")
        self.assertEqual(w["prior_candidate"]["source"]["length"], 1974)
        idx = json.loads(INDEX.read_text(encoding="utf-8"))
        ev = idx["evidence_sha256"]
        self.assertEqual(
            ev["research/work-items/RE-007-i3920-clearinghouse-fold-2703230/bodies.bin"],
            hashlib.sha256((PKT / "bodies.bin").read_bytes()).hexdigest(),
        )
        self.assertEqual(
            ev["research/work-items/RE-007-i3920-clearinghouse-fold-2703230/records.json"],
            hashlib.sha256((PKT / "records.json").read_bytes()).hexdigest(),
        )

    def test_three_dex_registry_unwinds_validate(self):
        target = uc.load_target()
        w_fold, = self.fold_shard["windows"]
        self.assertTrue(ur.validate_unwind_record(w_fold["unwind"], w_fold["start"], target))
        checked = set()
        for w in self.seven_shard["windows"]:
            if w["start"] in (0x25D5950, 0x50BB630):
                self.assertIn("unwind", w)
                self.assertEqual(w["unwind"]["result"], "padding")
                self.assertEqual((w["unwind"]["fde_bytes"], w["unwind"]["lsda_bytes"]), (60, 16))
                self.assertTrue(ur.validate_unwind_record(w["unwind"], w["start"], target))
                checked.add(w["start"])
        self.assertEqual(checked, {0x25D5950, 0x50BB630})

    def test_committed_evidence_text_clean(self):
        touched = [
            "research/byte-windows/dex-registry-clearinghouse-fold.json",
            "research/byte-windows/seven-dex-registry-02-1226.json",
            "research/byte-windows.json",
            "research/work-items/RE-007-i3920-clearinghouse-fold-2703230/MANIFEST.sha256",
            "research/work-items/RE-007-i3920-clearinghouse-fold-2703230/README.md",
            "research/work-items/RE-007-i3920-clearinghouse-fold-2703230/build.json",
            "research/work-items/RE-007-i3920-clearinghouse-fold-2703230/offline.log",
            "research/work-items/RE-007-i3920-clearinghouse-fold-2703230/records.json",
        ]
        for rel in touched:
            name, why = ev_text.examine(rel)
            self.assertIsNone(why, f"{name}: {why}")


if __name__ == "__main__":
    unittest.main()
