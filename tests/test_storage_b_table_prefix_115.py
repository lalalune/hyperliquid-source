"""RE-009 #3910. Exercise the independently linked table key constructors."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-b-table-prefix"
spec = importlib.util.spec_from_file_location("table_prefix", PACKET / "verify.py")
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


class TablePrefix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = p.elf.target()
        cls.report = json.loads((PACKET / "records.json").read_text())
        cls.data = bytes.fromhex((PACKET / "rebuilt.hex").read_text())

    def bodies(self, row):
        start, off = row["start"], row["source_offset"]
        n = row["end"]-start
        return [self.data[off:off+n], self.node.read(start, n)]

    def test_graph_and_registered_subset(self):
        p.replay(self.node, self.report, self.data)
        name = "research/byte-windows/storage-b-table-prefix.json"
        registry = json.loads((ROOT / "research/byte-windows.json").read_text())
        if name not in registry["shards"]:
            # Registered elsewhere: 7444817c86 landed this packet without its shard because
            # RE-009-node115-db-prefix-key and RE-015-node115-evm-db-table-helpers already
            # registered both FDEs. Each must be one live window with the same extent and bytes.
            import sys
            sys.path.insert(0, str(ROOT / "tools"))
            from byte_progress import load_registry
            live = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"]
            for row in self.report["records"][:2]:
                other, = [w for w in live if w["start"] < row["end"] and row["start"] < w["end"]]
                self.assertEqual((other["start"], other["end"], other["target_body_sha256"], other["component"]),
                                 (row["start"], row["end"], row["target_body_sha256"], "storage"))
                self.assertNotIn(PACKET.relative_to(ROOT).as_posix(), other["source"]["path"])
            self.assertEqual([(r["start"], r["end"]) for r in self.report["records"][:2]],
                             [(0x57c4620, 0x57c4710), (0x57c4710, 0x57c4869)])
            return
        self.assertEqual(registry["shards"].count(name), 1)
        shard = json.loads((ROOT / name).read_text())
        self.assertEqual([(r["start"], r["end"]) for r in shard["windows"]],
                         [(0x57c4620, 0x57c4710), (0x57c4710, 0x57c4869)])
        for i, win in enumerate(shard["windows"]):
            self.assertEqual(win["relocations"]["pointer"], ["records", i, "relocations"])
            self.assertEqual(win["source"]["body_sha256"], self.report["records"][i]["source_body_sha256"])

    def test_each_byte_including_all_link_fields(self):
        for row in self.report["records"][:2]:
            for side in range(2):
                pair = self.bodies(row)
                buf = pair[side] = bytearray(pair[side])
                for i in range(len(buf)):
                    buf[i] ^= 1
                    with self.assertRaises(ValueError):
                        p.check(self.node, row, *pair, self.report["links"])
                    buf[i] ^= 1

    def test_wrong_got_referent(self):
        node = copy.copy(self.node)
        node.got = dict(node.got)
        node.got[p.MALLOC] = node.got[p.FREE]
        row = self.report["records"][0]
        with self.assertRaisesRegex(ValueError, "GOT"):
            p.check(node, row, *self.bodies(row), self.report["links"])

    def test_wrong_join_or_local_drop_rejected(self):
        for row in self.report["records"][:2]:
            for addr in [p.JOIN, p.DROP]:
                links = dict(self.report["links"])
                links[hex(addr)] += 16
                with self.assertRaisesRegex(ValueError, "source referent"):
                    p.check(self.node, row, *self.bodies(row), links)
            bad = copy.deepcopy(row)
            field, = [f for f in bad["relocations"] if f["target_operand"] == p.DROP]
            field["addend"] -= 4
            with self.assertRaisesRegex(ValueError, "section relocation"):
                p.check(self.node, bad, *self.bodies(row), self.report["links"])

    def test_wrong_extent_and_location(self):
        row = self.report["records"][0]
        with self.assertRaisesRegex(ValueError, "extent"):
            p.check(self.node, dict(row, end=row["end"]+1), *self.bodies(row), self.report["links"])
        bad = copy.deepcopy(self.report)
        bad["overflow_location"][1] += 1
        with self.assertRaisesRegex(ValueError, "location"):
            p.replay(self.node, bad, self.data)
