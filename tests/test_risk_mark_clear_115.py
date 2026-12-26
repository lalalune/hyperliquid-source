"""Node #115 Mark-list clear: committed unequal extents and reproducible rebuild."""
import hashlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-mark-clear"
EXPECTED = ("0/1 complete FDEs relocation-qualified (0 raw-equal), 412 target bytes, "
            "0 raw-equal bytes, 0 non-relocation differences, 1 unmatched, "
            "2 negative controls rejected")


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def has_toolchain():
    if not shutil.which("rustc") or not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    return probe.returncode == 0 and probe.stdout.startswith("rustc 1.95.0 ")


class RiskMarkClear115Test(unittest.TestCase):
    def test_committed_extent_mismatch(self):
        proc = run("--report")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(EXPECTED, proc.stdout)
        self.assertIn("built=405 target=412", proc.stdout)

    @unittest.skipUnless(has_toolchain(), "rustc 1.95.0 is not installed")
    def test_rebuild_is_identical(self):
        proc = run("--rebuild")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(EXPECTED + ", rebuild identical", proc.stdout)

    def test_records_bind_target_and_complete_fde(self):
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(doc["target"]["sha256"],
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual([(r["start"], r["end"], r["built_bytes"], r["status"]) for r in doc["records"]],
                         [(0x366CC80, 0x366CE1C, 405, "unmatched-extent")])
        self.assertIsNone(doc["records"][0]["relocations"])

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
        self.assertEqual({name for _, name in rows}, {'research/work-items/RE-007-node115-risk-mark-clear/README.md', 'research/work-items/RE-007-node115-risk-mark-clear/offline.log', 'research/work-items/RE-007-node115-risk-mark-clear/bodies.bin', 'research/work-items/RE-007-node115-risk-mark-clear/packet.json', 'research/work-items/RE-007-node115-risk-mark-clear/records.json', 'research/work-items/RE-007-node115-risk-mark-clear/register.py', 'research/work-items/RE-007-node115-risk-mark-clear/target.objdump.txt', 'research/work-items/RE-007-node115-risk-mark-clear/variants.tsv', 'research/work-items/RE-007-node115-risk-mark-clear/verify.py'})
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
