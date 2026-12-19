"""Node #115 deficit rows collector 0x3c6df60 and callees: committed bodies compare, and rebuild when possible."""
import importlib.util
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-007-node115-risk-deficit-rows"
CRATE = ROOT / "src" / "node115-risk-deficit-rows"
EXPECTED = ("4/4 complete FDEs relocation-qualified (0 raw-equal), 2003 target bytes, "
            "1879 raw-equal bytes, 0 non-relocation differences, 0 unmatched, "
            "20 negative controls rejected")


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def can_rebuild():
    """rustc 1.95.0 plus the locked indexmap/rayon/jemallocator sources already present (no network)."""
    if not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    if probe.returncode != 0 or not probe.stdout.startswith("rustc 1.95.0 "):
        return False
    fetch = subprocess.run(["cargo", "+1.95.0", "fetch", "--locked", "--offline", "--manifest-path",
                            str(CRATE / "Cargo.toml")], capture_output=True, text=True, check=False)
    return fetch.returncode == 0


class DeficitRows115Test(unittest.TestCase):
    def test_committed_bodies_compare_with_target(self):
        proc = run()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(EXPECTED, proc.stdout)

    @unittest.skipUnless(can_rebuild(), "rustc 1.95.0 or locked crate sources unavailable")
    def test_rebuild_is_identical(self):
        proc = run("--rebuild")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(EXPECTED + ", rebuild identical", proc.stdout)

    def test_records_bind_target_windows_and_owners(self):
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(doc["target"]["sha256"],
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual([(r["start"], r["end"], r["status"], r["component"], r["dependency"])
                          for r in doc["records"]],
                         [(0x3C6DF60, 0x3C6E0DF, "relocation-qualified", "foundation", None),
                          (0x3D9BDF0, 0x3D9C14E, "relocation-qualified", "risk", "vendored-crates"),
                          (0x3D9B560, 0x3D9B72D, "relocation-qualified", "foundation", "rust-alloc"),
                          (0x3CF8840, 0x3CF8969, "relocation-qualified", "foundation", "rust-core")])
        self.assertEqual(sorted({x["resolved"] for x in doc["records"][0]["relocations"]}),
                         ["0x388d9c0", "0x3cf37b0", "0x3cf8840", "0x3d9b560", "0x3d9bdf0", "0x436cfe0",
                          "0x452dac0", "0x4566240", "0x63f0a50", "0x64df4c0", "0x64e90a0"])
        self.assertEqual(sorted({x["resolved"] for x in doc["records"][1]["relocations"]}),
                         ["0x3d85e60", "0x3ebf2d0", "0x43bd910", "0x45921c0", "0x5bbd780", "0x63f0a50",
                          "0x647a740", "0x64df4a0", "0x64df4c0", "0x64df508", "0x64df520", "0x64e4e70"])

    def test_corrupted_body_is_rejected(self):
        """Flipping the last unmasked byte (verify.py flips the first) stops each window qualifying."""
        spec = importlib.util.spec_from_file_location("deficit_rows_verify", PACKET / "verify.py")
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

    def test_threshold_and_tag_in_target(self):
        """The 64-row threshold and the i64::MIN tag the model tests rely on are in the target bytes."""
        spec = importlib.util.spec_from_file_location("deficit_rows_verify2", PACKET / "verify.py")
        v = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(v)
        target = v.Target()
        self.assertEqual(target.read(0x3C6DFE9, 4), bytes.fromhex("4883fa40"))  # cmp rdx,0x40
        self.assertEqual(target.read(0x3C6E01C, 10), bytes.fromhex("48b80000000000000080"))
        self.assertEqual(target.read(0x3C6E070, 4), bytes.fromhex("4883fe15"))  # cmp rsi,0x15


if __name__ == "__main__":
    unittest.main()
