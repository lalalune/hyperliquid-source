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
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line]
        self.assertGreaterEqual(len(rows), 8)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
