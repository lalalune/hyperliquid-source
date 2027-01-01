"""Unit tests and fail-closed controls for RE-002 #11364 / RE-010 #3924 node #115 action-dispatch unwind closure."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-agy-action-dispatch-closure"
TARGET = ROOT / "artifacts/node/115/hl-node"
UPGRADED_ROUTERS = (0x2BDA7C0, 0x2BDBAA0, 0x54A2F90, 0x54A3A00, 0x55F99B0, 0x55FAA80)


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AgyActionDispatchUnwindClosure115Tests(unittest.TestCase):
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
        mod = _load("agy_action_dispatch_unwind_closure_verify", PKT / "verify.py")
        mod.verify(self_test=True)

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_unwind_registry_auto_imports_all_99_as_equal_or_padding(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import unwind_compare_115 as uc
        import unwind_registry as ur

        doc = json.loads((PKT / "records.json").read_text(encoding="utf-8"))
        rows = doc["records"]
        self.assertEqual(len(rows), 99)

        target = uc.load_target()
        merged = ur.import_ledgers(target, ROOT)
        rel_tsv = "research/work-items/RE-002-i11364-unwind-sweep-agy-action-dispatch-closure/results.tsv"

        equal_cnt = padding_cnt = 0
        for r in rows:
            va = int(r["start"], 16)
            self.assertIn(va, merged, f"{va:#x} missing from tools/unwind_registry.py")
            rec = merged[va]
            self.assertIn(rec["result"], ("equal", "padding"), f"{va:#x} got {rec['result']}")
            if rec["result"] == "equal":
                equal_cnt += 1
            else:
                padding_cnt += 1
        self.assertEqual(equal_cnt + padding_cnt, 99)

        # All 6 previously non-equal routers must now be upgraded to equal/padding via our sweep
        for va in UPGRADED_ROUTERS:
            rec = merged[va]
            self.assertIn(rec["result"], ("equal", "padding"), f"router {va:#x} not upgraded: {rec}")
            self.assertEqual(rec["evidence"], rel_tsv, f"router {va:#x} evidence={rec['evidence']}")


if __name__ == "__main__":
    unittest.main()
