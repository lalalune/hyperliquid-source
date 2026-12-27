"""Node #115 spot hold reservation 0x3bf4b00: committed body compares, and rebuilds when possible."""
import hashlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-spot-hold-reserve"
CRATE = ROOT / "src" / "node115-risk-spot-hold-reserve"
EXPECTED = ("1/1 complete FDEs relocation-qualified (0 raw-equal), 293 target bytes, "
            "270 raw-equal bytes, 0 non-relocation differences, 0 unmatched, "
            "4 negative controls rejected")


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def can_rebuild():
    """rustc 1.95.0 plus the locked indexmap/hashbrown sources already cached (no network)."""
    if not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    if probe.returncode != 0 or not probe.stdout.startswith("rustc 1.95.0 "):
        return False
    fetch = subprocess.run(["cargo", "+1.95.0", "fetch", "--locked", "--offline", "--manifest-path",
                            str(CRATE / "Cargo.toml")], capture_output=True, text=True, check=False)
    return fetch.returncode == 0


class SpotHoldReserve115Test(unittest.TestCase):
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
                         [(0x3BF4B00, 0x3BF4C25, "relocation-qualified")])
        resolved = [row["resolved"] for row in doc["records"][0]["relocations"]]
        self.assertEqual(resolved, ["0x4717440", "0x3ee69c0", "0x3ccabb0", "0x3f16820",
                                    "0x3d08df0", "0x6476660", "0x64df620"])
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
        self.assertEqual({name.strip().lstrip('*') for _, name in rows}, {'research/work-items/RE-007-node115-risk-spot-hold-reserve/bodies.bin', 'research/work-items/RE-007-node115-risk-spot-hold-reserve/comparison.txt', 'research/work-items/RE-007-node115-risk-spot-hold-reserve/packet.json', 'research/work-items/RE-007-node115-risk-spot-hold-reserve/README.md', 'research/work-items/RE-007-node115-risk-spot-hold-reserve/records.json', 'research/work-items/RE-007-node115-risk-spot-hold-reserve/register.py', 'research/work-items/RE-007-node115-risk-spot-hold-reserve/target-disassembly.txt', 'research/work-items/RE-007-node115-risk-spot-hold-reserve/verify.py', 'src/node115-risk-spot-hold-reserve/Cargo.lock', 'src/node115-risk-spot-hold-reserve/Cargo.toml', 'src/node115-risk-spot-hold-reserve/main.rs', 'src/node115-risk-spot-hold-reserve/README.md', 'tests/test_risk_spot_hold_reserve_115.py'})
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
