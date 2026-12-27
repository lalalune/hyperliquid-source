"""Node #115 risk IndexMap lookups 0x3c06c10 and 0x3c048f0: committed bodies still compare, and rebuild when possible."""
import hashlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-indexmap-lookups"
EXPECTED = ("2/2 complete FDEs relocation-qualified (0 raw-equal), 301 target bytes, "
            "281 raw-equal bytes, 0 non-relocation differences, 0 unmatched, "
            "6 negative controls rejected")


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def has_toolchain():
    if not shutil.which("rustc") or not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    return probe.returncode == 0 and probe.stdout.startswith("rustc 1.95.0 ")


class RiskIndexmapLookups115Test(unittest.TestCase):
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
                         [(0x3C06C10, 0x3C06C95, "relocation-qualified"),
                          (0x3C048F0, 0x3C04998, "relocation-qualified")])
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
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-risk-indexmap-lookups/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['research/work-items/RE-007-node115-risk-indexmap-lookups/README.md', 'research/work-items/RE-007-node115-risk-indexmap-lookups/bodies.bin', 'research/work-items/RE-007-node115-risk-indexmap-lookups/callers.py', 'research/work-items/RE-007-node115-risk-indexmap-lookups/cfi.sh', 'research/work-items/RE-007-node115-risk-indexmap-lookups/location.py', 'research/work-items/RE-007-node115-risk-indexmap-lookups/offline.log', 'research/work-items/RE-007-node115-risk-indexmap-lookups/packet.json', 'research/work-items/RE-007-node115-risk-indexmap-lookups/records.json', 'research/work-items/RE-007-node115-risk-indexmap-lookups/register.py', 'research/work-items/RE-007-node115-risk-indexmap-lookups/scan.sh', 'research/work-items/RE-007-node115-risk-indexmap-lookups/variants.py', 'research/work-items/RE-007-node115-risk-indexmap-lookups/verify.py', 'src/node115-risk-indexmap-lookups/Cargo.lock', 'src/node115-risk-indexmap-lookups/Cargo.toml', 'src/node115-risk-indexmap-lookups/README.md', 'src/node115-risk-indexmap-lookups/src/main.rs', 'src/node115-risk-indexmap-lookups/tests/target_vectors.rs', 'tests/test_risk_indexmap_lookups_115.py'])
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line]
        self.assertGreaterEqual(len(rows), 8)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
