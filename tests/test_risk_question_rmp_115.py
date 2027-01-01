"""Node #115 risk question rmp-serde serializers 0x3c03730, 0x3c03900, 0x3c055a0, 0x3c057a0, 0x3c0bfe0 and 0x3c0c360: committed bodies still compare, and rebuild when possible."""
import hashlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-question-rmp"
EXPECTED = ("6/6 complete FDEs relocation-qualified (0 raw-equal), 3359 target bytes, "
            "3120 raw-equal bytes, 0 non-relocation differences, 0 unmatched, "
            "18 negative controls rejected")


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def has_toolchain():
    if not shutil.which("rustc") or not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    return probe.returncode == 0 and probe.stdout.startswith("rustc 1.95.0 ")


class RiskQuestionRmp115Test(unittest.TestCase):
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
                         [(0x3C03730, 0x3C038F1, "relocation-qualified"),
                          (0x3C03900, 0x3C03C0D, "relocation-qualified"),
                          (0x3C057A0, 0x3C058B0, "relocation-qualified"),
                          (0x3C0BFE0, 0x3C0C1DB, "relocation-qualified"),
                          (0x3C0C360, 0x3C0C6AB, "relocation-qualified"),
                          (0x3C055A0, 0x3C0579B, "relocation-qualified")])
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
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-risk-question-rmp/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['research/work-items/RE-007-node115-risk-question-rmp/README.md', 'research/work-items/RE-007-node115-risk-question-rmp/bodies.bin', 'research/work-items/RE-007-node115-risk-question-rmp/callers.py', 'research/work-items/RE-007-node115-risk-question-rmp/cfi.sh', 'research/work-items/RE-007-node115-risk-question-rmp/cfi_compare.py', 'research/work-items/RE-007-node115-risk-question-rmp/negatives.py', 'research/work-items/RE-007-node115-risk-question-rmp/offline.log', 'research/work-items/RE-007-node115-risk-question-rmp/packet.json', 'research/work-items/RE-007-node115-risk-question-rmp/records.json', 'research/work-items/RE-007-node115-risk-question-rmp/register.py', 'research/work-items/RE-007-node115-risk-question-rmp/verify.py', 'src/node115-risk-question-rmp/Cargo.lock', 'src/node115-risk-question-rmp/Cargo.toml', 'src/node115-risk-question-rmp/README.md', 'src/node115-risk-question-rmp/src/main.rs', 'tests/test_risk_question_rmp_115.py'])
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line]
        self.assertGreaterEqual(len(rows), 8)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
