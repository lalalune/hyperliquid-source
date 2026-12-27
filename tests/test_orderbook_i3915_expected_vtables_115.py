"""RE-006 #3915: orderbook dyn Expected vtables equal their rebuilt ones; altered bytes are refused."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3915-orderbook-expected-vtables"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class OrderbookExpectedVtables115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-i3915-orderbook-expected-vtables/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'crate/.cargo/config.toml', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/hash128/Cargo.toml', 'crate/hash128/src/lib.rs', 'crate/src/main.rs', 'leascan.log', 'leascan.py', 'offline.log', 'ours.elf', 'rebuild.log', 'records.json', 'vtables.bin', 'vtables.py'])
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
        shard = json.loads((ROOT / "research/data-windows/fp-orderbook-expected-vtables.json").read_text())["data_windows"]
        elsewhere = {"0x642d938", "0x642fd00", "0x64335f0", "0x6452880", "0x64a1aa0", "0x64a3858", "0x64b6c60"}
        slabs = {"0x64255d0", "0x64265b0"}
        other = json.loads((PACKET.parent / "RE-006-i3915-vtable/records.json").read_text())["vtables"]
        second = {r["address"]: r for r in other if r["address"] in slabs}
        self.assertEqual(set(second), slabs)
        self.assertEqual({r["address"] for r in records if r["address"] in slabs}, slabs)
        for r in records:
            if r["address"] in slabs:
                self.assertEqual((r["type"], r["component"], r["slot_target"]), ("Slab", "orderbook", "0x2420900"))
                other_row = second[r["address"]]
                self.assertEqual(r["ours_sha256"], other_row["source_sha256"])
                self.assertEqual(r["relocations"], other_row["relocations"])
        kept = [r for r in records if r["component"] in ("orderbook", "action-wire", "foundation", "assets")
                and r["address"] not in elsewhere]
        self.assertEqual([w["component"] for w in shard], [r["component"] for r in kept])
        self.assertEqual([w.get("dependency") for w in shard], [r.get("slot_dependency") for r in kept])
        self.assertEqual(len(shard), 206)
        self.assertEqual(sum("dependency" in w for w in shard), 42)
        self.assertEqual({r["component"] for r in records if r["address"] in elsewhere}, {"foundation"})
        for r in kept:
            self.assertTrue(r["slot_window"], r["address"])
        market = [r for r in records if "referenced_str_texts_equal" in r]
        self.assertEqual(len(market), 26)
        for r in market:
            self.assertEqual(r["component"], "assets", r["address"])
            self.assertEqual(r["referenced_str_texts_equal"], [r["type"].split("<")[1].rstrip(">")], r["address"])
        for r in records:
            self.assertTrue(all(c["equal_outside_relocation"] for c in r["fmt_callees"]), r["address"])
            if "drop_target" in r:
                self.assertTrue(r["drop_equal_outside_relocation"], r["address"])
                self.assertEqual([x["offset"] for x in r["relocations"]], [0, 24])
        dropped = [r for r in kept if "drop_target" in r]
        self.assertEqual(sorted((r["type"], r["component"]) for r in dropped),
                         sorted([("OrderCore", "orderbook")] * 10 + [("Relationships", "orderbook")] * 6
                                + [("Relationships", "action-wire")]
                                + [("Option<OrderBuilderInfo>", "foundation")] * 7 + [("Vec<Oid>", "foundation")] * 6
                                + [("VecDeque<Oid>", "orderbook")] * 2 + [("VecDeque<PriorityDequeEntry>", "orderbook")] * 2))

    def test_data_windows_load(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        for shard, count in [("fp-orderbook-expected-vtables", 206), ("ob-vtable", 26)]:
            with self.subTest(shard=shard):
                path = ROOT / "research/data-windows" / (shard + ".json")
                entries = json.loads(path.read_text())["data_windows"]
                wanted = {r["id"]: r["address"] for r in entries}
                self.assertEqual(len(wanted), count)
                mine = [r for r in coverage["data_windows"] if r["id"] in wanted]
                self.assertEqual(len(mine), count)
                self.assertEqual({r["id"]: r["address"] for r in mine}, wanted)
                self.assertTrue(all(r["raw_equal"] for r in mine))
                self.assertEqual(sorted({r["relocation_bytes"] for r in mine}), [8, 16])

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
