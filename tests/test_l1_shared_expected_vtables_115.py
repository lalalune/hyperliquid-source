"""RE-001 #3914: l1-shared dyn Expected vtables equal their rebuilt ones; altered bytes are refused."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-l1-shared-expected-vtables"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class L1SharedExpectedVtables115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3914-l1-shared-expected-vtables/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'crate/.cargo/config.toml', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/src/main.rs', 'offline.log', 'ours.elf', 'owner-filter.log', 'owner_filter.py', 'rebuild.log', 'records.json', 'vtables.bin', 'vtables.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        done = subprocess.run([sys.executable, str(PACKET / "vtables.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        # Other packets keep registering data windows, so the last line can only grow.
        *lines, left_out = done.stdout.splitlines()
        *recorded, left_out_then = (PACKET / "offline.log").read_text().splitlines()[1:]
        self.assertEqual(lines, recorded)
        prefix = "left out, already a data window of another packet: "
        now, then = (line.removeprefix(prefix).split() for line in (left_out, left_out_then))
        self.assertTrue(left_out.startswith(prefix) and left_out_then.startswith(prefix))
        self.assertLessEqual(set(then[1:]), set(now[1:]))
        self.assertEqual((int(now[0]), int(then[0])), (len(now) - 1, len(then) - 1))
        own = {r["address"] for r in json.loads((PACKET / "records.json").read_text())["vtables"]}
        self.assertFalse(own & set(now[1:]))

    def test_counts(self):
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(records["vtables"]), 35)
        self.assertEqual(len(records["ours_slots"]), 18)
        shard = json.loads((ROOT / "research/data-windows/fp-l1-shared-expected-vtables.json").read_text())
        self.assertEqual(sum(w["size"] for w in shard["data_windows"]), 1120)
        self.assertTrue(all(w["component"] == "l1-shared" for w in shard["data_windows"]))

    def test_controls(self):
        records = json.loads((PACKET / "records.json").read_text())
        blob = (PACKET / "vtables.bin").read_bytes()
        row = records["vtables"][0]
        va, relocs = int(row["address"], 16), row["relocations"]
        node = bytes(16) + (1).to_bytes(8, "little") + bytes(8)
        dynamic = {va + 24: (8, int(row["slot_target"], 16))}
        source = blob[row["source_offset"]:row["source_offset"] + 32]
        self.assertTrue(byte_progress.compare_data(source, node, relocs, dynamic, va)["raw_equal"])
        bad = bytearray(source)
        bad[16] = 8
        self.assertFalse(byte_progress.compare_data(bytes(bad), node, relocs, dynamic, va)["relocation_qualified"])
        with self.assertRaises(Exception):
            byte_progress.compare_data(source, node, relocs, {va + 24: (8, 0x1234)}, va)
        with self.assertRaises(Exception):
            byte_progress.compare_data(source, node, [], dynamic, va)


if __name__ == "__main__":
    unittest.main()
