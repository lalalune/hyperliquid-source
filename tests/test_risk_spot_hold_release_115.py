"""Node #115 spot hold release: committed bodies still compare, and rebuild when possible."""
import hashlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-spot-hold-release"
EXPECTED = ("1/1 complete FDEs relocation-qualified (0 raw-equal), 317 target bytes, "
            "286 raw-equal bytes, 0 non-relocation differences, 0 unmatched, "
            "3 negative controls rejected")


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def has_toolchain():
    if not shutil.which("rustc") or not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    return probe.returncode == 0 and probe.stdout.startswith("rustc 1.95.0 ")


class SpotHoldRelease115Test(unittest.TestCase):
    def test_committed_bodies_compare_with_target(self):
        proc = run()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(EXPECTED, proc.stdout)

    @unittest.skipUnless(has_toolchain(), "rustc 1.95.0 is not installed")
    def test_rebuild_is_identical(self):
        proc = run("--rebuild")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(EXPECTED + ", rebuild identical", proc.stdout)

    def test_records_bind_target_and_windows(self):
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(doc["target"]["sha256"],
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual([(r["start"], r["end"], r["status"]) for r in doc["records"]],
                         [(0x3C0DAF0, 0x3C0DC2D, "relocation-qualified")])
        self.assertTrue(all(r["component"] == "risk" for r in doc["records"]))

    def test_corrupted_body_is_rejected(self):
        bodies = PACKET / "bodies.bin"
        original = bodies.read_bytes()
        try:
            bodies.write_bytes(bytes([original[0] ^ 1]) + original[1:])
            self.assertNotEqual(run().returncode, 0)
        finally:
            bodies.write_bytes(original)

    def test_manifest_matches_files(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-risk-spot-hold-release/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['research/work-items/RE-007-node115-risk-spot-hold-release/README.md', 'research/work-items/RE-007-node115-risk-spot-hold-release/bodies.bin', 'research/work-items/RE-007-node115-risk-spot-hold-release/comparison.txt', 'research/work-items/RE-007-node115-risk-spot-hold-release/offline.log', 'research/work-items/RE-007-node115-risk-spot-hold-release/packet.json', 'research/work-items/RE-007-node115-risk-spot-hold-release/records.json', 'research/work-items/RE-007-node115-risk-spot-hold-release/register.py', 'research/work-items/RE-007-node115-risk-spot-hold-release/target-disassembly.txt', 'research/work-items/RE-007-node115-risk-spot-hold-release/verify.py', 'src/node115-risk-spot-hold-release/Cargo.lock', 'src/node115-risk-spot-hold-release/Cargo.toml', 'src/node115-risk-spot-hold-release/README.md', 'src/node115-risk-spot-hold-release/ext/Cargo.toml', 'src/node115-risk-spot-hold-release/ext/src/lib.rs', 'src/node115-risk-spot-hold-release/src/main.rs', 'src/node115-risk-spot-hold-release/vendor/equivalent-1.0.2/.cargo_vcs_info.json', 'src/node115-risk-spot-hold-release/vendor/equivalent-1.0.2/.github/workflows/ci.yml', 'src/node115-risk-spot-hold-release/vendor/equivalent-1.0.2/.gitignore', 'src/node115-risk-spot-hold-release/vendor/equivalent-1.0.2/Cargo.lock', 'src/node115-risk-spot-hold-release/vendor/equivalent-1.0.2/Cargo.toml', 'src/node115-risk-spot-hold-release/vendor/equivalent-1.0.2/Cargo.toml.orig', 'src/node115-risk-spot-hold-release/vendor/equivalent-1.0.2/LICENSE-APACHE', 'src/node115-risk-spot-hold-release/vendor/equivalent-1.0.2/LICENSE-MIT', 'src/node115-risk-spot-hold-release/vendor/equivalent-1.0.2/README.md', 'src/node115-risk-spot-hold-release/vendor/equivalent-1.0.2/src/lib.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/.cargo_vcs_info.json', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/.gitignore', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/CHANGELOG.md', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/Cargo.lock', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/Cargo.toml', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/Cargo.toml.orig', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/Cross.toml', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/LICENSE-APACHE', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/LICENSE-MIT', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/README.md', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/benches/bench.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/benches/insert_unique_unchecked.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/benches/set_ops.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/clippy.toml', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/control/bitmask.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/control/group/generic.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/control/group/lsx.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/control/group/mod.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/control/group/neon.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/control/group/sse2.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/control/mod.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/control/tag.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/external_trait_impls/mod.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/external_trait_impls/rayon/helpers.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/external_trait_impls/rayon/map.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/external_trait_impls/rayon/mod.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/external_trait_impls/rayon/raw.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/external_trait_impls/rayon/set.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/external_trait_impls/rayon/table.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/external_trait_impls/serde.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/lib.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/macros.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/map.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/raw/alloc.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/raw/mod.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/raw_entry.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/rustc_entry.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/scopeguard.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/set.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/table.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/src/util.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/tests/equivalent_trait.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/tests/hasher.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/tests/rayon.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/tests/serde.rs', 'src/node115-risk-spot-hold-release/vendor/hashbrown-0.15.4/tests/set.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/.cargo_vcs_info.json', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/.github/workflows/ci.yml', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/.gitignore', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/.rustfmt.toml', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/Cargo.lock', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/Cargo.toml', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/Cargo.toml.orig', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/LICENSE-APACHE', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/LICENSE-MIT', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/README.md', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/RELEASES.md', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/benches/bench.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/benches/faststring.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/arbitrary.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/borsh.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/lib.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/macros.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/map.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/map/core.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/map/core/entry.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/map/core/extract.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/map/core/raw_entry_v1.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/map/iter.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/map/mutable.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/map/serde_seq.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/map/slice.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/map/tests.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/rayon/map.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/rayon/mod.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/rayon/set.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/serde.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/set.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/set/iter.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/set/mutable.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/set/slice.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/set/tests.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/util.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/tests/equivalent_trait.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/tests/macros_full_path.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/tests/quick.rs', 'src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/tests/tests.rs', 'tests/test_risk_spot_hold_release_115.py'])
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line]
        self.assertGreaterEqual(len(rows), 8)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
