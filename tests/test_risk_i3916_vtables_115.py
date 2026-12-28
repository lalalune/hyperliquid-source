"""RE-007 #3916: risk dyn Expected and dyn Debug vtables equal their rebuilt ones; altered bytes are refused."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3916-risk-vtables"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class RiskVtables115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-i3916-risk-vtables/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'candidates.tsv', 'crate/.cargo/config.toml', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/src/main.rs', 'offline.log', 'ours.elf', 'rebuild.log', 'records.json', 'scan.log', 'scan.py', 'vtables.bin', 'vtables.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        done = subprocess.run([sys.executable, str(PACKET / "vtables.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(done.stdout, (PACKET / "offline.log").read_text().split("\n", 1)[1])

    def test_toolchain(self):
        comment = (PACKET / "ours.elf").read_bytes()
        self.assertIn(b"rustc version 1.95.0", comment)
        self.assertNotIn(b"rustc version 1.97", comment)

    def test_owners(self):
        records = json.loads((PACKET / "records.json").read_text())["vtables"]
        shard = json.loads((ROOT / "research/data-windows/fp-risk-vtables.json").read_text())["data_windows"]
        self.assertEqual(len(shard), 13)
        self.assertEqual({w["component"] for w in shard}, {"risk"})
        self.assertEqual([w["address"] for w in shard], [int(r["address"], 16) for r in records])
        for r in records:
            self.assertTrue(r["slot_window"], r["address"])
            self.assertEqual(r["component"], "risk")
            self.assertTrue(all(c["equal_outside_relocation"] for c in r["fmt_callees"]), r["address"])
            self.assertNotIn("drop_target", r)

    def test_candidates(self):
        rows = (PACKET / "candidates.tsv").read_text().splitlines()[1:]
        paired = {r["address"] for r in json.loads((PACKET / "records.json").read_text())["vtables"]}
        self.assertEqual(len(rows), 21)
        self.assertTrue(paired <= {row.split()[0] for row in rows})

    def test_data_windows_load(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-risk-") and "-vtable-" in r["id"]]
        self.assertEqual(len(mine), 13)
        self.assertTrue(all(r["raw_equal"] for r in mine))
        self.assertEqual(sorted({r["relocation_bytes"] for r in mine}), [8])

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
