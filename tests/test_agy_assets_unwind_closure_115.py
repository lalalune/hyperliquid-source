"""Unit tests and fail-closed controls for RE-002 #11364 / RE-004 #3908 node #115 assets unwind closure."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-agy-assets-closure"
SWEEP_REL = "research/work-items/RE-002-i11364-unwind-sweep-agy-assets-closure/results.tsv"
TARGET = ROOT / "artifacts/node/115/hl-node"
EXCLUDED_EXTENT_MISMATCH = {0x55C86C0}


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AgyAssetsUnwindClosure115Tests(unittest.TestCase):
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
        mod = _load("agy_assets_unwind_closure_verify", PKT / "verify.py")
        mod.verify(self_test=True)

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_unwind_registry_auto_imports_all_117_and_closes_assets(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress as bp
        import unwind_compare_115 as uc
        import unwind_registry as ur

        doc = json.loads((PKT / "records.json").read_text(encoding="utf-8"))
        rows = doc["records"]
        self.assertEqual(len(rows), 117)

        target = uc.load_target()
        before = ur.import_ledgers(target, ROOT, exclude=(SWEEP_REL,))
        after = ur.import_ledgers(target, ROOT)

        for r in rows:
            va = int(r["start"], 16)
            self.assertNotIn(va, before, f"{r['start']} was already covered before this sweep")
            self.assertIn(va, after, f"{r['start']} was not auto-imported by unwind_registry")
            rec = after[va]
            self.assertEqual(rec["result"], r["result"], f"{r['start']} verdict mismatch")
            self.assertIn(rec["result"], ("equal", "padding"))
            self.assertEqual(rec["record"], r["record"], f"{r['start']} digest mismatch")
            self.assertEqual(rec["evidence"], SWEEP_REL, f"{r['start']} evidence mismatch")

        # Verify live tools/unwind_registry.py covers >= 1,031 first-party assets windows
        # and >= 62 assets dependency windows (0 non-equal across all covered windows;
        # newer upstream code windows added after the audit_part1.json baseline do not
        # regress this closure check).
        reg = bp.load_registry(ROOT)
        fp_covered = dep_covered = 0
        fp_non_equal, dep_non_equal = [], []
        for w in reg["windows"]:
            if w.get("target", "node115") != "node115" or w.get("component") != "assets":
                continue
            va = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
            if va in EXCLUDED_EXTENT_MISMATCH or w.get("comparison_mode") == "extent-mismatch":
                continue
            fde = target.fdes.get(va)
            if fde is None or fde["end"] != w["end"]:
                continue
            rec = after.get(va)
            if rec is None:
                continue
            if w.get("dependency"):
                if rec["result"] in ("equal", "padding"):
                    dep_covered += 1
                else:
                    dep_non_equal.append((hex(va), rec["result"]))
            else:
                if rec["result"] in ("equal", "padding"):
                    fp_covered += 1
                else:
                    fp_non_equal.append((hex(va), rec["result"]))

        self.assertGreaterEqual(fp_covered, 1031)
        self.assertGreaterEqual(dep_covered, 62)
        self.assertEqual(fp_non_equal, [], f"assets fp non-equal unwinds: {fp_non_equal[:10]}")
        self.assertEqual(dep_non_equal, [], f"assets dep non-equal unwinds: {dep_non_equal[:10]}")


if __name__ == "__main__":
    unittest.main()
