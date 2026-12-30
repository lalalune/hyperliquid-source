"""RE-011 #3912: action-wire dyn Expected vtables equal their rebuilt ones; altered bytes are refused."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3912-action-wire-expected-vtables"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class ActionWireExpectedVtables115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3912-action-wire-expected-vtables/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'crate/.cargo/config.toml', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/src/main.rs', 'offline.log', 'ours.elf', 'rebuild.log', 'records.json', 'vtables.bin', 'vtables.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        done = subprocess.run([sys.executable, str(PACKET / "vtables.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        def facts(text):  # without the two lines that list what other packets own or register today
            return [l for l in text.splitlines() if not l.startswith(("text matches skipped ", "vtables already registered "))]
        log = (PACKET / "offline.log").read_text().split("\n", 1)[1]
        self.assertEqual(facts(done.stdout), facts(log))
        self.assertEqual(len(facts(log)), len(log.splitlines()) - 2)

    def test_count_and_owner(self):
        rows = json.loads((PACKET / "records.json").read_text())["vtables"]
        self.assertEqual(len(rows), 39)
        self.assertEqual(len({r["slot_target"] for r in rows}), 39)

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
