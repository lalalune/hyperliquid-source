"""Node #115 rank collection fold 0x3913ec0: committed body compares, and rebuilds when possible."""
import hashlib
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-rank-collect"
CRATE = ROOT / "src" / "node115-risk-rank-collect"
EXPECTED = ("2/2 complete FDEs relocation-qualified (0 raw-equal), 937 target bytes, "
            "883 raw-equal bytes, 0 non-relocation differences, 0 unmatched, "
            "6 negative controls rejected")


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def can_rebuild():
    """rustc 1.95.0 plus the locked indexmap/rayon/jemallocator sources already cached (no network)."""
    if not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    if probe.returncode != 0 or not probe.stdout.startswith("rustc 1.95.0 "):
        return False
    fetch = subprocess.run(["cargo", "+1.95.0", "fetch", "--locked", "--offline", "--manifest-path",
                            str(CRATE / "Cargo.toml")], capture_output=True, text=True, check=False)
    return fetch.returncode == 0


class RankCollect115Test(unittest.TestCase):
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
                         [(0x3913EC0, 0x391403F, "relocation-qualified"),
                          (0x3EBD810, 0x3EBDA3A, "relocation-qualified")])
        self.assertEqual(sorted({x["resolved"] for x in doc["records"][0]["relocations"]}),
                         ["0x446b840", "0x4716be0", "0x63f0a50", "0x64df4a0", "0x64e8ca0"])
        self.assertEqual(sorted({x["resolved"] for x in doc["records"][1]["relocations"]}),
                         ["0x35c3940", "0x3913ec0", "0x3b92090", "0x5bbd780", "0x648f4f8", "0x64df4a0",
                          "0x64df6b8", "0x64e4e70", "0x7d3c9f"])
        self.assertTrue(all(r["dependency"] == "vendored-crates" for r in doc["records"]))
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
        self.assertEqual({name.strip() for _, name in rows}, {'research/work-items/RE-007-node115-risk-rank-collect/README.md', 'research/work-items/RE-007-node115-risk-rank-collect/bodies.bin', 'research/work-items/RE-007-node115-risk-rank-collect/callers.py', 'research/work-items/RE-007-node115-risk-rank-collect/offline.log', 'research/work-items/RE-007-node115-risk-rank-collect/packet.json', 'research/work-items/RE-007-node115-risk-rank-collect/records.json', 'research/work-items/RE-007-node115-risk-rank-collect/register.py', 'research/work-items/RE-007-node115-risk-rank-collect/verify.py', 'src/node115-risk-rank-collect/Cargo.lock', 'src/node115-risk-rank-collect/Cargo.toml', 'src/node115-risk-rank-collect/main.rs', 'src/node115-risk-rank-collect/README.md', 'src/node115-risk-rank-collect/rows/Cargo.toml', 'src/node115-risk-rank-collect/rows/lib.rs', 'tests/test_risk_rank_collect_115.py'})
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
