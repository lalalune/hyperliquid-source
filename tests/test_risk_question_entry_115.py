"""Node #115 risk question-list serialize_entry instances 0x4649b80, 0x466e1a0, 0x464fb00, 0x465cac0, 0x465e1c0, 0x4658ca0, 0x465a9e0, 0x4648350 and the one-field struct serializer 0x4491020: committed bodies still compare, and rebuild when possible."""
import hashlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-question-entry"
EXPECTED = ("9/9 complete FDEs relocation-qualified (0 raw-equal), 13230 target bytes, "
            "12355 raw-equal bytes, 0 non-relocation differences, 0 unmatched, "
            "27 negative controls rejected")


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def has_toolchain():
    if not shutil.which("rustc") or not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    return probe.returncode == 0 and probe.stdout.startswith("rustc 1.95.0 ")


class RiskQuestionEntry115Test(unittest.TestCase):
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
                         [(0x4649B80, 0x464A259, "relocation-qualified"),
                          (0x466E1A0, 0x466E879, "relocation-qualified"),
                          (0x464FB00, 0x46501D9, "relocation-qualified"),
                          (0x465CAC0, 0x465D199, "relocation-qualified"),
                          (0x465E1C0, 0x465E927, "relocation-qualified"),
                          (0x4658CA0, 0x465905B, "relocation-qualified"),
                          (0x465A9E0, 0x465AD9B, "relocation-qualified"),
                          (0x4648350, 0x4648AB7, "relocation-qualified"),
                          (0x4491020, 0x4491226, "relocation-qualified")])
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
        self.assertGreaterEqual(len(rows), 8)
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip()), ['research/work-items/RE-007-node115-risk-question-entry/README.md', 'research/work-items/RE-007-node115-risk-question-entry/bodies.bin', 'research/work-items/RE-007-node115-risk-question-entry/callers.py', 'research/work-items/RE-007-node115-risk-question-entry/cfi.sh', 'research/work-items/RE-007-node115-risk-question-entry/cfi_compare.py', 'research/work-items/RE-007-node115-risk-question-entry/negatives.py', 'research/work-items/RE-007-node115-risk-question-entry/offline.log', 'research/work-items/RE-007-node115-risk-question-entry/packet.json', 'research/work-items/RE-007-node115-risk-question-entry/records.json', 'research/work-items/RE-007-node115-risk-question-entry/register.py', 'research/work-items/RE-007-node115-risk-question-entry/verify.py', 'src/node115-risk-question-entry/Cargo.lock', 'src/node115-risk-question-entry/Cargo.toml', 'src/node115-risk-question-entry/README.md', 'src/node115-risk-question-entry/src/main.rs', 'tests/test_risk_question_entry_115.py'])
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
