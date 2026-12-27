"""Node #115 risk OutcomeSpec / OutcomeEntry rmp-serde serializers (10 windows in three copy groups): committed bodies still compare, and rebuild when possible."""
import hashlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-outcome-rmp"
EXPECTED = ("10/10 complete FDEs relocation-qualified (0 raw-equal), 7079 target bytes, "
            "6559 raw-equal bytes, 0 non-relocation differences, 0 unmatched, "
            "30 negative controls rejected")


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def has_toolchain():
    if not shutil.which("rustc") or not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    return probe.returncode == 0 and probe.stdout.startswith("rustc 1.95.0 ")


class RiskOutcomeRmp115Test(unittest.TestCase):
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
                         [(0x2BB0220, 0x2BB03AE, "relocation-qualified"),
                          (0x2BB0660, 0x2BB095F, "relocation-qualified"),
                          (0x2BB1880, 0x2BB1AC2, "relocation-qualified"),
                          (0x2BB1AD0, 0x2BB1E72, "relocation-qualified"),
                          (0x3C02F50, 0x3C0324F, "relocation-qualified"),
                          (0x3C04AA0, 0x3C04E4E, "relocation-qualified"),
                          (0x4D797F0, 0x4D79AEF, "relocation-qualified"),
                          (0x4D79DA0, 0x4D79F2E, "relocation-qualified"),
                          (0x4D7AA20, 0x4D7AC6E, "relocation-qualified"),
                          (0x4D7ADF0, 0x4D7B19E, "relocation-qualified")])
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
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-risk-outcome-rmp/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['research/work-items/RE-007-node115-risk-outcome-rmp/README.md', 'research/work-items/RE-007-node115-risk-outcome-rmp/bodies.bin', 'research/work-items/RE-007-node115-risk-outcome-rmp/crates.sha256', 'research/work-items/RE-007-node115-risk-outcome-rmp/negatives.py', 'research/work-items/RE-007-node115-risk-outcome-rmp/offline-rebuild.log', 'research/work-items/RE-007-node115-risk-outcome-rmp/offline-rebuild.md', 'research/work-items/RE-007-node115-risk-outcome-rmp/offline.log', 'research/work-items/RE-007-node115-risk-outcome-rmp/packet.json', 'research/work-items/RE-007-node115-risk-outcome-rmp/records.json', 'research/work-items/RE-007-node115-risk-outcome-rmp/register.py', 'research/work-items/RE-007-node115-risk-outcome-rmp/verify.py', 'src/node115-risk-outcome-rmp/Cargo.lock', 'src/node115-risk-outcome-rmp/Cargo.toml', 'src/node115-risk-outcome-rmp/README.md', 'src/node115-risk-outcome-rmp/src/main.rs', 'src/node115-risk-outcome-rmp/vendor/fixed-hash-0.8.0/.cargo_vcs_info.json', 'src/node115-risk-outcome-rmp/vendor/fixed-hash-0.8.0/CHANGELOG.md', 'src/node115-risk-outcome-rmp/vendor/fixed-hash-0.8.0/Cargo.toml', 'src/node115-risk-outcome-rmp/vendor/fixed-hash-0.8.0/Cargo.toml.orig', 'src/node115-risk-outcome-rmp/vendor/fixed-hash-0.8.0/README.md', 'src/node115-risk-outcome-rmp/vendor/fixed-hash-0.8.0/benches/cmp.rs', 'src/node115-risk-outcome-rmp/vendor/fixed-hash-0.8.0/src/hash.rs', 'src/node115-risk-outcome-rmp/vendor/fixed-hash-0.8.0/src/lib.rs', 'src/node115-risk-outcome-rmp/vendor/fixed-hash-0.8.0/src/tests.rs', 'src/node115-risk-outcome-rmp/vendor/hex-0.4.3/.cargo_vcs_info.json', 'src/node115-risk-outcome-rmp/vendor/hex-0.4.3/.github/workflows/rust.yml', 'src/node115-risk-outcome-rmp/vendor/hex-0.4.3/.gitignore', 'src/node115-risk-outcome-rmp/vendor/hex-0.4.3/.gitlab-ci.yml', 'src/node115-risk-outcome-rmp/vendor/hex-0.4.3/.travis.yml', 'src/node115-risk-outcome-rmp/vendor/hex-0.4.3/Cargo.toml', 'src/node115-risk-outcome-rmp/vendor/hex-0.4.3/Cargo.toml.orig', 'src/node115-risk-outcome-rmp/vendor/hex-0.4.3/LICENSE-APACHE', 'src/node115-risk-outcome-rmp/vendor/hex-0.4.3/LICENSE-MIT', 'src/node115-risk-outcome-rmp/vendor/hex-0.4.3/README.md', 'src/node115-risk-outcome-rmp/vendor/hex-0.4.3/benches/hex.rs', 'src/node115-risk-outcome-rmp/vendor/hex-0.4.3/src/error.rs', 'src/node115-risk-outcome-rmp/vendor/hex-0.4.3/src/lib.rs', 'src/node115-risk-outcome-rmp/vendor/hex-0.4.3/src/serde.rs', 'src/node115-risk-outcome-rmp/vendor/hex-0.4.3/tests/serde.rs', 'src/node115-risk-outcome-rmp/vendor/hex-0.4.3/tests/version-number.rs', 'src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0/.cargo_vcs_info.json', 'src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0/CHANGELOG.md', 'src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0/Cargo.toml', 'src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0/Cargo.toml.orig', 'src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0/benches/impl_serde.rs', 'src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0/benches/input.rs', 'src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0/src/lib.rs', 'src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0/src/serialize.rs', 'src/node115-risk-outcome-rmp/vendor/primitive-types-0.12.2/.cargo_vcs_info.json', 'src/node115-risk-outcome-rmp/vendor/primitive-types-0.12.2/CHANGELOG.md', 'src/node115-risk-outcome-rmp/vendor/primitive-types-0.12.2/Cargo.toml', 'src/node115-risk-outcome-rmp/vendor/primitive-types-0.12.2/Cargo.toml.orig', 'src/node115-risk-outcome-rmp/vendor/primitive-types-0.12.2/src/fp_conversion.rs', 'src/node115-risk-outcome-rmp/vendor/primitive-types-0.12.2/src/lib.rs', 'src/node115-risk-outcome-rmp/vendor/primitive-types-0.12.2/tests/fp_conversion.rs', 'src/node115-risk-outcome-rmp/vendor/primitive-types-0.12.2/tests/num_traits.rs', 'src/node115-risk-outcome-rmp/vendor/primitive-types-0.12.2/tests/scale_info.rs', 'src/node115-risk-outcome-rmp/vendor/static_assertions-1.1.0/.cargo_vcs_info.json', 'src/node115-risk-outcome-rmp/vendor/static_assertions-1.1.0/CHANGELOG.md', 'src/node115-risk-outcome-rmp/vendor/static_assertions-1.1.0/Cargo.toml', 'src/node115-risk-outcome-rmp/vendor/static_assertions-1.1.0/Cargo.toml.orig', 'src/node115-risk-outcome-rmp/vendor/static_assertions-1.1.0/LICENSE-APACHE', 'src/node115-risk-outcome-rmp/vendor/static_assertions-1.1.0/LICENSE-MIT', 'src/node115-risk-outcome-rmp/vendor/static_assertions-1.1.0/README.md', 'src/node115-risk-outcome-rmp/vendor/static_assertions-1.1.0/src/assert_cfg.rs', 'src/node115-risk-outcome-rmp/vendor/static_assertions-1.1.0/src/assert_eq_align.rs', 'src/node115-risk-outcome-rmp/vendor/static_assertions-1.1.0/src/assert_eq_size.rs', 'src/node115-risk-outcome-rmp/vendor/static_assertions-1.1.0/src/assert_fields.rs', 'src/node115-risk-outcome-rmp/vendor/static_assertions-1.1.0/src/assert_impl.rs', 'src/node115-risk-outcome-rmp/vendor/static_assertions-1.1.0/src/assert_obj_safe.rs', 'src/node115-risk-outcome-rmp/vendor/static_assertions-1.1.0/src/assert_trait.rs', 'src/node115-risk-outcome-rmp/vendor/static_assertions-1.1.0/src/assert_type.rs', 'src/node115-risk-outcome-rmp/vendor/static_assertions-1.1.0/src/const_assert.rs', 'src/node115-risk-outcome-rmp/vendor/static_assertions-1.1.0/src/lib.rs', 'src/node115-risk-outcome-rmp/vendor/uint-0.9.5/.cargo_vcs_info.json', 'src/node115-risk-outcome-rmp/vendor/uint-0.9.5/CHANGELOG.md', 'src/node115-risk-outcome-rmp/vendor/uint-0.9.5/Cargo.lock', 'src/node115-risk-outcome-rmp/vendor/uint-0.9.5/Cargo.toml', 'src/node115-risk-outcome-rmp/vendor/uint-0.9.5/Cargo.toml.orig', 'src/node115-risk-outcome-rmp/vendor/uint-0.9.5/README.md', 'src/node115-risk-outcome-rmp/vendor/uint-0.9.5/benches/bigint.rs', 'src/node115-risk-outcome-rmp/vendor/uint-0.9.5/examples/modular.rs', 'src/node115-risk-outcome-rmp/vendor/uint-0.9.5/src/lib.rs', 'src/node115-risk-outcome-rmp/vendor/uint-0.9.5/src/uint.rs', 'src/node115-risk-outcome-rmp/vendor/uint-0.9.5/tests/uint_tests.rs', 'tests/test_risk_outcome_rmp_115.py'])
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line]
        self.assertGreaterEqual(len(rows), 8)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
