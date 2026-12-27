"""Node #115 user-state net notional reader: committed bodies still compare, and rebuild when possible."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-user-state-ntl"
EXPECTED = '1/1 complete FDEs relocation-qualified (0 raw-equal), 626 target bytes, 571 raw-equal bytes, 0 non-relocation differences, 0 unmatched, 3 negative controls rejected'


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def has_toolchain():
    if not shutil.which("rustc"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    return probe.returncode == 0 and probe.stdout.startswith("rustc 1.95.0 ")


class Risk115Test(unittest.TestCase):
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
                         [(0x3BEB700, 0x3BEB972, "relocation-qualified")])
        self.assertTrue(all(r["component"] == "risk" for r in doc["records"]))

    def test_corrupted_body_is_rejected(self):
        original = (PACKET / "bodies.bin").read_bytes()
        with tempfile.TemporaryDirectory() as temp:
            copy = Path(temp) / "bodies.bin"
            copy.write_bytes(original)
            self.assertEqual(run("--bodies", str(copy)).returncode, 0)
            copy.write_bytes(bytes([original[0] ^ 1]) + original[1:])
            self.assertNotEqual(run("--bodies", str(copy)).returncode, 0)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), original)

    def test_manifest_matches_files(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['research/work-items/RE-007-node115-risk-user-state-ntl/README.md', 'research/work-items/RE-007-node115-risk-user-state-ntl/bodies.bin', 'research/work-items/RE-007-node115-risk-user-state-ntl/comparison.txt', 'research/work-items/RE-007-node115-risk-user-state-ntl/packet.json', 'research/work-items/RE-007-node115-risk-user-state-ntl/records.json', 'research/work-items/RE-007-node115-risk-user-state-ntl/register.py', 'research/work-items/RE-007-node115-risk-user-state-ntl/target-disassembly.txt', 'research/work-items/RE-007-node115-risk-user-state-ntl/verify.py', 'src/node115-risk-user-state-ntl/Cargo.lock', 'src/node115-risk-user-state-ntl/Cargo.toml', 'src/node115-risk-user-state-ntl/README.md', 'src/node115-risk-user-state-ntl/main.rs', 'src/node115-risk-user-state-ntl/opaque/Cargo.toml', 'src/node115-risk-user-state-ntl/opaque/lib.rs', 'tests/test_risk_user_state_ntl_115.py'])
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line]
        self.assertGreaterEqual(len(rows), 8)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
