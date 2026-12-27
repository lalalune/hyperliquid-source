"""Node #115 oracle price-average batch 0x447f950: committed body compares, and rebuilds when possible."""
import hashlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-average-samples"
CRATE = ROOT / "src" / "node115-risk-average-samples"
EXPECTED = ("1/1 complete FDEs relocation-qualified (0 raw-equal), 360 target bytes, "
            "337 raw-equal bytes, 0 non-relocation differences, 0 unmatched, "
            "8 negative controls rejected")


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def can_rebuild():
    """rustc 1.95.0; the workspace uses only in-repo vendored crates."""
    if not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    if probe.returncode != 0 or not probe.stdout.startswith("rustc 1.95.0 "):
        return False
    fetch = subprocess.run(["cargo", "+1.95.0", "fetch", "--locked", "--offline", "--manifest-path",
                            str(CRATE / "Cargo.toml")], capture_output=True, text=True, check=False)
    return fetch.returncode == 0


class AverageSamples115Test(unittest.TestCase):
    def test_committed_body_compares_with_target(self):
        proc = run()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(EXPECTED, proc.stdout)

    @unittest.skipUnless(can_rebuild(), "rustc 1.95.0 or cached locked crates unavailable")
    def test_rebuild_is_identical(self):
        proc = run("--rebuild")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(EXPECTED + ", rebuild identical", proc.stdout)

    def test_records_bind_target_and_window(self):
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(doc["target"]["sha256"],
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual([(r["start"], r["end"], r["status"]) for r in doc["records"]],
                         [(0x447F950, 0x447FAB8, "relocation-qualified")])
        rec = doc["records"][0]
        self.assertEqual(rec["component"], "risk")
        self.assertEqual(rec["non_relocation_difference_offsets"], [])
        resolved = sorted(r["resolved"] for r in rec["relocations"])
        self.assertEqual(resolved, ["0x3cd4600", "0x3f15ab0", "0x4525f90", "0x63f0a50", "0x64df4a0", "0x64df4a0"])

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
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-risk-average-samples/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['research/work-items/RE-007-node115-risk-average-samples/README.md', 'research/work-items/RE-007-node115-risk-average-samples/bodies.bin', 'research/work-items/RE-007-node115-risk-average-samples/experiments.py', 'research/work-items/RE-007-node115-risk-average-samples/offline.log', 'research/work-items/RE-007-node115-risk-average-samples/packet.json', 'research/work-items/RE-007-node115-risk-average-samples/records.json', 'research/work-items/RE-007-node115-risk-average-samples/register.py', 'research/work-items/RE-007-node115-risk-average-samples/unwind.py', 'research/work-items/RE-007-node115-risk-average-samples/verify.py', 'src/node115-risk-average-samples/Cargo.lock', 'src/node115-risk-average-samples/Cargo.toml', 'src/node115-risk-average-samples/README.md', 'src/node115-risk-average-samples/bin/Cargo.toml', 'src/node115-risk-average-samples/bin/src/main.rs', 'src/node115-risk-average-samples/l1/Cargo.toml', 'src/node115-risk-average-samples/l1/src/lib.rs', 'tests/test_risk_average_samples_115.py'])
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line]
        self.assertGreaterEqual(len(rows), 12)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
