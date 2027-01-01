"""Unit tests and fail-closed controls for RE-002 #11364 / RE-008 #3926 node #115 consensus unwind closure."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-agy-consensus-closure"
SWEEP_REL = "research/work-items/RE-002-i11364-unwind-sweep-agy-consensus-closure/results.tsv"
TARGET = ROOT / "artifacts/node/115/hl-node"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AgyConsensusUnwindClosure115Tests(unittest.TestCase):
    def test_manifest_sha256_covers_all_packet_files(self):
        manifest = PKT / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file(), f"missing {manifest}")
        rows = [
            line.strip().split("  ", 1)
            for line in manifest.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(rows), 4)
        for want, name in rows:
            got = hashlib.sha256((PKT / name).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"digest mismatch for {PKT.name}/{name}")
        files = {
            p.relative_to(PKT).as_posix()
            for p in sorted(PKT.rglob("*"))
            if p.is_file() and "__pycache__" not in p.parts
        }
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_verify_self_test_and_controls_pure_stdlib(self):
        mod = _load("agy_consensus_unwind_closure_verify", PKT / "verify.py")
        mod.verify(self_test=True)

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_unwind_registry_auto_imports_all_203_records(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import unwind_compare_115 as uc
        import unwind_registry as ur

        doc = json.loads((PKT / "records.json").read_text(encoding="utf-8"))
        rows = doc["records"]
        self.assertEqual(len(rows), 203)

        target = uc.load_target()
        after = ur.import_ledgers(target, ROOT)

        for r in rows:
            va = int(r["start"], 16)
            self.assertIn(va, after, f"{r['start']} was not auto-imported by unwind_registry")
            rec = after[va]
            self.assertIn(rec["result"], ("equal", "padding"))
            if rec["evidence"] == SWEEP_REL:
                self.assertEqual(rec["result"], r["result"], f"{r['start']} verdict mismatch")
                self.assertEqual(rec["record"], r["record"], f"{r['start']} digest mismatch")


if __name__ == "__main__":
    unittest.main()
