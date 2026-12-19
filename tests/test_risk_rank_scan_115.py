"""Node #115 rank scan 0x3914de0 / 0x3ebe180: committed bodies compare, and rebuild when possible."""
import importlib.util
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-rank-scan"
CRATE = ROOT / "src" / "node115-risk-rank-scan"
EXPECTED = ("2/2 complete FDEs relocation-qualified (0 raw-equal), 1049 target bytes, "
            "998 raw-equal bytes, 0 non-relocation differences, 0 unmatched, "
            "11 negative controls rejected")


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


class RankScan115Test(unittest.TestCase):
    def test_committed_bodies_compare_with_target(self):
        proc = run()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(EXPECTED, proc.stdout)

    @unittest.skipUnless(can_rebuild(), "rustc 1.95.0 or cached locked crates unavailable")
    def test_rebuild_is_identical(self):
        proc = run("--rebuild")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(EXPECTED + ", rebuild identical", proc.stdout)

    def test_records_bind_target_and_windows(self):
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(doc["target"]["sha256"],
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual([(r["start"], r["end"], r["status"]) for r in doc["records"]],
                         [(0x3914DE0, 0x3914F8F, "relocation-qualified"),
                          (0x3EBE180, 0x3EBE3EA, "relocation-qualified")])
        self.assertEqual(sorted({x["resolved"] for x in doc["records"][0]["relocations"]}),
                         ["0x446b840", "0x63f0a50", "0x64df4a0", "0x64e8cb0"])
        self.assertEqual(sorted({x["resolved"] for x in doc["records"][1]["relocations"]}),
                         ["0x35c3520", "0x3914de0", "0x3b92220", "0x5bbd780", "0x646f030", "0x64df4a0",
                          "0x64df6b8", "0x64e4e70", "0x7a160f"])
        self.assertTrue(all(r["dependency"] == "vendored-crates" for r in doc["records"]))
        self.assertTrue(all(r["component"] == "risk" for r in doc["records"]))

    def test_corrupted_body_is_rejected(self):
        """Flipping the last unmasked byte (verify.py flips the first) stops each window qualifying."""
        spec = importlib.util.spec_from_file_location("rank_scan_verify", PACKET / "verify.py")
        v = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(v)
        target = v.Target()
        doc = json.loads((PACKET / "records.json").read_text())
        bodies = (PACKET / "bodies.bin").read_bytes()
        for record in doc["records"]:
            body = bytearray(bodies[record["source_offset"]:record["source_offset"] + record["built_bytes"]])
            masked = {o for r in record["relocations"] for o in range(r["offset"], r["offset"] + 4)}
            rows = v.strip(record["relocations"])
            captured = target.read(record["start"], record["end"] - record["start"])
            self.assertTrue(v.bp.compare(bytes(body), captured, rows)["relocation_qualified"])
            last = max(i for i in range(len(body)) if i not in masked)
            body[last] ^= 0x80
            self.assertFalse(v.bp.compare(bytes(body), captured, rows)["relocation_qualified"])


if __name__ == "__main__":
    unittest.main()
