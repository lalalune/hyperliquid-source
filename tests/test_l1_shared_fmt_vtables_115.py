"""RE-001 issue 3914: fmt trait-object vtables of Round, Decibps and ConsensusTxHash as data windows; altered bytes are refused."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-l1-shared-fmt-vtables"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import byte_progress


EXPECTED_MANIFEST_ENTRIES = (
    'README.md',
    'fmtvt.py',
    'offline.log',
    'probe.bin',
    'probe.o',
    'probe.rs',
    'records.json',
)


class L1SharedFmtVtables115(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(
            sorted(line.split(None, 1)[1].strip().lstrip("*")
                   for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
                   if line.strip()),
            sorted(EXPECTED_MANIFEST_ENTRIES),
            "manifest entries mismatch",
        )
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        done = subprocess.run([sys.executable, str(PACKET / "fmtvt.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertTrue((PACKET / "offline.log").read_text().endswith(done.stdout))

    def test_counts(self):
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(records["vtables"]), 20)
        self.assertEqual(len(records["skipped"]), 2)
        self.assertTrue(all(r["raw_equal"] for r in records["vtables"]))

    def test_controls(self):
        records = json.loads((PACKET / "records.json").read_text())
        blob = (PACKET / "probe.bin").read_bytes()
        row = records["vtables"][0]
        va, relocs = int(row["address"], 16), row["relocations"]
        node = bytes(8) + (8).to_bytes(8, "little") + (8).to_bytes(8, "little") + bytes(8)
        dynamic = {va + 24: (8, int(row["slot"], 16))}
        source = blob[row["source_offset"]:row["source_offset"] + 32]
        self.assertTrue(byte_progress.compare_data(source, node, relocs, dynamic, va)["raw_equal"])
        bad = bytearray(source)
        bad[8] = 16
        self.assertFalse(byte_progress.compare_data(bytes(bad), node, relocs, dynamic, va)["relocation_qualified"])
        with self.assertRaises(Exception):
            byte_progress.compare_data(source, node, relocs, {va + 24: (8, 0x1234)}, va)


if __name__ == "__main__":
    unittest.main()
