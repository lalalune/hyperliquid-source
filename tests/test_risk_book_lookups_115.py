"""Node #115 risk book lookups 0x3c07530 and 0x3c087b0: committed bodies still compare, and rebuild when possible."""
import hashlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-book-lookups"
EXPECTED = ("2/2 complete FDEs relocation-qualified (0 raw-equal), 533 target bytes, "
            "491 raw-equal bytes, 0 non-relocation differences, 0 unmatched, "
            "6 negative controls rejected")

EXPECTED_MANIFEST_ENTRIES = (
    "research/work-items/RE-007-node115-risk-book-lookups/README.md",
    "research/work-items/RE-007-node115-risk-book-lookups/bodies.bin",
    "research/work-items/RE-007-node115-risk-book-lookups/callers.py",
    "research/work-items/RE-007-node115-risk-book-lookups/cfi.sh",
    "research/work-items/RE-007-node115-risk-book-lookups/cfi_compare.py",
    "research/work-items/RE-007-node115-risk-book-lookups/compare.py",
    "research/work-items/RE-007-node115-risk-book-lookups/diff.sh",
    "research/work-items/RE-007-node115-risk-book-lookups/offline.log",
    "research/work-items/RE-007-node115-risk-book-lookups/packet.json",
    "research/work-items/RE-007-node115-risk-book-lookups/records.json",
    "research/work-items/RE-007-node115-risk-book-lookups/register.py",
    "research/work-items/RE-007-node115-risk-book-lookups/scan.sh",
    "research/work-items/RE-007-node115-risk-book-lookups/variants.py",
    "research/work-items/RE-007-node115-risk-book-lookups/verify.py",
    "src/node115-risk-book-lookups/Cargo.lock",
    "src/node115-risk-book-lookups/Cargo.toml",
    "src/node115-risk-book-lookups/README.md",
    "src/node115-risk-book-lookups/src/main.rs",
    "src/node115-risk-book-lookups/tests/target_vectors.rs",
    "tests/test_risk_book_lookups_115.py",
)


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def has_toolchain():
    if not shutil.which("rustc") or not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    return probe.returncode == 0 and probe.stdout.startswith("rustc 1.95.0 ")


class RiskBookLookups115Test(unittest.TestCase):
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
                         [(0x3C07530, 0x3C075F3, "relocation-qualified"),
                          (0x3C087B0, 0x3C08902, "relocation-qualified")])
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
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line]
        self.assertEqual(
            sorted(name.strip().lstrip("*") for _, name in rows),
            sorted(EXPECTED_MANIFEST_ENTRIES),
            "manifest entries mismatch",
        )
        self.assertGreaterEqual(len(rows), 8)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
