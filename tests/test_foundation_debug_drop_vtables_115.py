"""RE-001 #3906: dyn Debug vtables with drop glue referenced by foundation code; altered bytes are refused."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-debug-drop-vtables"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class FoundationDebugDropVtables115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-debug-drop-vtables/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'crate/.cargo/config.toml', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/src/main.rs', 'offline.log', 'ours.elf', 'rebuild.log', 'records.json', 'targets.tsv', 'vtables.bin', 'vtables.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        done = subprocess.run([sys.executable, str(PACKET / "vtables.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(done.stdout, (PACKET / "offline.log").read_text().split("\n", 1)[1])

    def test_counts(self):
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(records["vtables"]), 13)
        self.assertEqual(records["refused"], [])
        shard = json.loads((ROOT / "research/data-windows/foundation-debug-drop-vtables.json").read_text())
        self.assertEqual(sum(w["size"] for w in shard["data_windows"]), 416)

    def test_controls(self):
        records = json.loads((PACKET / "records.json").read_text())
        blob = (PACKET / "vtables.bin").read_bytes()
        row = records["vtables"][0]
        va, relocs = int(row["address"], 16), row["relocations"]
        words = row["node_words"]
        node = b"".join(w.to_bytes(8, "little") for w in words)
        dynamic = dict([(va, (8, int(row["drop_target"], 16))), (va + 24, (8, int(row["slot_target"], 16)))])
        source = blob[row["source_offset"]:row["source_offset"] + 32]
        self.assertTrue(byte_progress.compare_data(source, node, relocs, dynamic, va)["raw_equal"])
        bad = bytearray(source)
        bad[8] ^= 0x10
        self.assertFalse(byte_progress.compare_data(bytes(bad), node, relocs, dynamic, va)["relocation_qualified"])
        with self.assertRaises(Exception):
            byte_progress.compare_data(source, node, relocs, dict([(va, (8, int(row["drop_target"], 16))), (va + 24, (8, 0x1234))]), va)
        with self.assertRaises(Exception):
            byte_progress.compare_data(source, node, [], dynamic, va)


if __name__ == "__main__":
    unittest.main()
