"""Node #115 clearinghouse notional share 0x44dcf80: committed body compares, and rebuilds when possible."""
import hashlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-ntl-share"
CRATE = ROOT / "src" / "node115-risk-ntl-share"
EXPECTED = ("1/1 complete FDEs relocation-qualified (0 raw-equal), 548 target bytes, "
            "496 raw-equal bytes, 0 non-relocation differences, 0 unmatched, "
            "14 negative controls rejected")


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def can_rebuild():
    """rustc 1.95.0; the workspace has no external dependencies."""
    if not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    if probe.returncode != 0 or not probe.stdout.startswith("rustc 1.95.0 "):
        return False
    fetch = subprocess.run(["cargo", "+1.95.0", "fetch", "--locked", "--offline", "--manifest-path",
                            str(CRATE / "Cargo.toml")], capture_output=True, text=True, check=False)
    return fetch.returncode == 0


class NtlShare115Test(unittest.TestCase):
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
                         [(0x44DCF80, 0x44DD1A4, "relocation-qualified")])
        rec = doc["records"][0]
        self.assertEqual(rec["component"], "risk")
        self.assertEqual(rec["non_relocation_difference_offsets"], [])
        resolved = sorted(r["resolved"] for r in rec["relocations"])
        for va in ("0x64e4ea8", "0x64df830", "0x64df620", "0x648bb28", "0x648ba50", "0x648ba20",
                   "0x459808", "0x459360", "0x458e50"):
            self.assertIn(va, resolved)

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
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-risk-ntl-share/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['research/work-items/RE-007-node115-risk-ntl-share/README.md', 'research/work-items/RE-007-node115-risk-ntl-share/bodies.bin', 'research/work-items/RE-007-node115-risk-ntl-share/inputs/3997d3f22f879f-lib.rs.txt', 'research/work-items/RE-007-node115-risk-ntl-share/offline.log', 'research/work-items/RE-007-node115-risk-ntl-share/packet.json', 'research/work-items/RE-007-node115-risk-ntl-share/records.json', 'research/work-items/RE-007-node115-risk-ntl-share/register.py', 'research/work-items/RE-007-node115-risk-ntl-share/verify.py', 'src/node115-risk-ntl-share/Cargo.lock', 'src/node115-risk-ntl-share/Cargo.toml', 'src/node115-risk-ntl-share/bin/Cargo.toml', 'src/node115-risk-ntl-share/bin/src/main.rs', 'src/node115-risk-ntl-share/l1/Cargo.toml', 'src/node115-risk-ntl-share/qtys/Cargo.toml', 'src/node115-risk-ntl-share/qtys/src/lib.rs', 'tests/test_risk_ntl_share_115.py'])
        rows = [line.split("  ", 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line]
        self.assertGreaterEqual(len(rows), 12)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
