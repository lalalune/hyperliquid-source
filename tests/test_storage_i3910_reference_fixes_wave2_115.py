"""RE-009 #3910 Wave 2: verify table-entry (5 windows 100%) and evm-open (0 position diffs) against node #115."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-storage-reference-fixes-wave2"
REF_CHECK = ROOT / "research/work-items/RE-009-i3910-storage-reference-check"
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestStorageI3910ReferenceFixesWave2115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not TARGET.is_file():
            raise unittest.SkipTest(f"missing target binary {TARGET}")
        cls.pkt = load_module("wave2_verify", PACKET / "verify.py")
        cls.rc = load_module("rc_verify", REF_CHECK / "verify.py")
        cls.target = cls.pkt.refs.Target()

    def test_01_manifest_and_committed_records(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-reference-fixes-wave2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'comparison.json', 'harness/evm-open/Cargo.lock', 'harness/evm-open/Cargo.toml', 'harness/evm-open/cache/Cargo.toml', 'harness/evm-open/cache/cache.rs', 'harness/evm-open/db/Cargo.toml', 'harness/evm-open/db/src/lib.rs', 'harness/evm-open/db/src/main.rs', 'harness/evm-open/db/src/owned_db_home.rs', 'harness/evm-open/db/src/rocks_db.rs', 'harness/evm-open/weight.sh', 'harness/rocks-sys/Cargo.toml', 'harness/rocks-sys/src/lib.rs', 'harness/table-entry/Cargo.lock', 'harness/table-entry/Cargo.toml', 'harness/table-entry/table_app/Cargo.toml', 'harness/table-entry/table_app/src/lib.rs', 'harness/table-entry/table_lib/Cargo.toml', 'harness/table-entry/table_lib/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        manifest_path = PACKET / "MANIFEST.sha256"
        lines = [l for l in manifest_path.read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 15)
        for line in lines:
            digest, rel = line.split("  ", 1)
            f = PACKET / rel
            self.assertTrue(f.is_file(), f"missing manifest entry {rel}")
            self.assertEqual(hashlib.sha256(f.read_bytes()).hexdigest(), digest, f"sha256 mismatch for {rel}")

        # Verify no __pycache__ or absolute host paths leaked into tracked text files
        for p in PACKET.rglob("*"):
            self.assertNotIn("__pycache__", p.parts)
            if p.is_file() and p.suffix in (".md", ".py", ".json", ".toml", ".rs", ".log", ".sh"):
                txt = p.read_text(errors="replace")
                for bad in ("/home/shaw/", "/srv/work/", "/tmp/"):
                    self.assertNotIn(bad, txt, f"path leak {bad!r} in {p.relative_to(PACKET)}")

        recs, blob, comp = self.pkt.check_committed(self.target)
        self.assertEqual(comp["target"]["sha256"], TARGET_SHA256)
        self.assertEqual(comp["total_windows"], 7)
        self.assertEqual(comp["total_bytes"], 6874)
        self.assertEqual(comp["equal_non_cell"], 198)
        self.assertEqual(comp["total_non_cell"], 199)
        self.assertEqual(comp["cell_fields"], 9)
        self.assertEqual(comp["windows_at_100_pct"], 6)
        self.assertEqual(comp["position_diffs"], 0)
        self.assertEqual(comp["callees_diffs"], 0)
        self.pkt.run_mutation_controls(self.target, recs, blob, comp)

    def test_02_monotone_improvement_over_reference_check(self):
        # Monotone-safe check against live RE-009-i3910-storage-reference-check records:
        # our wave2 records must be >= live reference-check on every shared window and strictly
        # dominate the original pre-wave2 baseline (41/42, 41/42, 39/42, 42/45).
        live_by = {r["start"]: r for r in self.rc.current()}
        ours_by = {r["start"]: r for r in json.loads((PACKET / "records.json").read_text())}
        orig_baseline = {
            "0x3704880": 41,
            "0x3704e80": 41,
            "0x3704210": 39,
            "0x4524660": 42,
        }
        for addr, orig_eq in orig_baseline.items():
            o_eq, o_nc, _ = self.pkt.score_record(ours_by[addr])
            self.assertGreater(o_eq, orig_eq, f"{addr}: expected improvement over baseline {orig_eq}")
            if addr in live_by:
                l_eq, l_nc, _ = self.pkt.score_record(live_by[addr])
                self.assertEqual(o_nc, l_nc, f"{addr}: non-cell count mismatch")
                self.assertGreaterEqual(o_eq, l_eq, f"{addr}: regressed below live reference-check")

        # Specifically verify 0x4524660 eliminates both position diffs (db/src/rocks_db.rs:58:49 & owned_db_home.rs:72:37)
        evm_rec = ours_by["0x4524660"]
        f_346 = next(f for f in evm_rec["fields"] if f["offset"] == 0x346)
        f_399 = next(f for f in evm_rec["fields"] if f["offset"] == 0x399)
        self.assertEqual(f_346["class"], "location")
        self.assertEqual(f_346["compiled"]["location"], ["db/src/rocks_db.rs", 58, 49])
        self.assertEqual(f_399["class"], "location")
        self.assertEqual(f_399["compiled"]["location"], ["db/src/owned_db_home.rs", 72, 37])

    def test_evm_open_uses_standalone_directory_cleanup(self):
        # The offline rebuild compares every record. Guard the feature
        # choice separately so refreshing the fixtures cannot hide cfg drift.
        import subprocess

        metadata = json.loads(subprocess.check_output([
            "cargo", "+1.95.0", "metadata", "--format-version", "1", "--locked", "--offline",
            "--manifest-path", str(PACKET / "harness/evm-open/Cargo.toml"),
        ], cwd=ROOT))
        database, = [p for p in metadata["packages"] if p["name"] == "node115-db"]
        self.assertEqual(Path(database["manifest_path"]).resolve(), ROOT / "src/node115-db/Cargo.toml")
        node, = [n for n in metadata["resolve"]["nodes"] if n["id"] == database["id"]]
        self.assertNotIn("shared-arguments", node["features"])

        records = json.loads((PACKET / "records.json").read_bytes())
        opened, = [r for r in records if r["start"] == "0x4524660"]
        cleanup = [f for f in opened["fields"] if f.get("to") == "0x1697d00"]
        self.assertEqual([f["offset"] for f in cleanup], [0x3cf, 0x469])
        for field in cleanup:
            self.assertEqual(field["class"], "code")
            self.assertIn("9drop_slow", field["compiled"]["function"])
            self.assertEqual(field["compiled"]["size"], 286)

    def test_03_offline_rebuild_unit_tests_and_controls_readonly(self):
        # Record pre-rebuild hashes to assert --rebuild is strictly read-only (never mutates tracked files)
        before = {
            p.relative_to(PACKET).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(PACKET.rglob("*"))
            if p.is_file() and "__pycache__" not in p.parts
        }
        lib = self.pkt.placer.library()
        import tempfile
        with tempfile.TemporaryDirectory(prefix="hl115_wave2_ut_") as td:
            n_tests = self.pkt.run_rust_unit_tests(Path(td))
            self.assertEqual(n_tests, 5)
        rebuilt_recs, rebuilt_blob, rebuilt_comp = self.pkt.rebuild_all(self.target, lib, run_controls=True)
        committed_blob = (PACKET / "bodies.bin").read_bytes()
        committed_recs = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rebuilt_blob, committed_blob)
        self.assertEqual(rebuilt_recs, committed_recs)
        self.assertEqual(rebuilt_comp["bodies_sha256"], hashlib.sha256(committed_blob).hexdigest())

        if self.pkt.os.environ.get("HL_DOUBLE_BUILD") == "1":
            recs2, blob2, _ = self.pkt.rebuild_all(self.target, lib, run_controls=False)
            self.assertEqual(blob2, committed_blob)
            self.assertEqual(recs2, committed_recs)

        after = {
            p.relative_to(PACKET).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(PACKET.rglob("*"))
            if p.is_file() and "__pycache__" not in p.parts
        }
        self.assertEqual(before, after, "--rebuild mutated tracked packet files!")


if __name__ == "__main__":
    unittest.main()
