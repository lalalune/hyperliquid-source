"""RE-009 #3910. Check the EVM hub owner operands, including bytes hidden by relocation masks."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-evm-hub-owners"
spec = importlib.util.spec_from_file_location("evm_hub_owners_115", PACKET / "verify.py")
hub = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hub)


class EvmHubOwners(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = hub.target()
        cls.report = json.loads((PACKET / "records.json").read_text())
        cls.data = bytes.fromhex((PACKET / "rebuilt.hex").read_text())

    def test_registered_source(self):
        hub.replay(self.node, self.report, self.data)
        shard = "research/byte-windows/storage-evm-hub-owners.json"
        registry = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(shard, registry["shards"])
        windows = json.loads((ROOT / shard).read_text())["windows"]
        self.assertEqual([w["start"] for w in windows], [hub.HUB, hub.VEC])
        self.assertNotIn("dependency", windows[0])
        self.assertEqual(windows[1]["dependency"], "rust-alloc")
        for i, win in enumerate(windows):
            row = self.report["records"][i]
            self.assertEqual(win["end"], row["end"])
            if win.get("relocations") is None:
                self.assertEqual(win["source"]["body_sha256"], win["target_body_sha256"])
            else:
                orig = win
                while isinstance(orig, dict) and orig["source"]["body_sha256"] != row["source_body_sha256"] and "prior_candidate" in orig:
                    orig = orig["prior_candidate"]
                self.assertEqual(orig["source"]["offset"], row["source_offset"])
                self.assertEqual(orig["source"]["body_sha256"], row["source_body_sha256"])
                self.assertEqual(orig["relocations"]["pointer"], ["records", i, "relocations"])

    def test_each_byte_including_all_displacements(self):
        for row in self.report["records"]:
            a = row["start"]
            n = row["end"] - a
            j = row["source_offset"]
            source = bytearray(self.data[j:j + n])
            target = bytearray(self.node.read(a, n))
            for body in source, target:
                for k in range(n):
                    body[k] ^= 1
                    with self.assertRaises(ValueError):
                        hub.check_fields(self.node, row, source, target)
                    body[k] ^= 1

    def test_wrong_got_referents(self):
        for slot, wrong in [(0x64E20C0, 0x1696DB0), (0x64E2078, 0x16961B0), (0x64DF6F0, 0x141E3A0)]:
            node = copy.copy(self.node)
            node.got = dict(node.got)
            node.got[slot] = wrong
            with self.assertRaisesRegex(ValueError, "target GOT"):
                hub.replay(node, self.report, self.data)

    def test_borrowed_reference_formatter_is_rejected(self):
        # A &&String capture links <&T as Display>::fmt in place of String Display 0x543c610.
        report = copy.deepcopy(self.report)
        link = report["records"][1]["relocations"][1]
        link["symbol"] = "_ZN44_$LT$$RF$T$u20$as$u20$core..fmt..Display$GT$3fmt17h0E"
        with self.assertRaisesRegex(ValueError, "symbol"):
            hub.replay(self.node, report, self.data)

    def test_changed_data_items(self):
        for i, j, value, message in [
            (0, 2, "c001", "data item"),
            (0, 6, "a Display implementation returned an error", "data item"),
            (0, 8, ".../library/alloc/src/string.rs:2916:15", "data item"),
            (1, 3, "c0015cc000", "data item"),
        ]:
            report = copy.deepcopy(self.report)
            report["records"][i]["relocations"][j]["data"] = value
            with self.assertRaisesRegex(ValueError, message):
                hub.replay(self.node, report, self.data)

    def test_context_controls(self):
        node = copy.copy(self.node)
        node.got = dict(node.got)
        node.got[0x64E2100] = 0x1697B60
        with self.assertRaisesRegex(ValueError, "directory drop"):
            hub.context(node)
        node = copy.copy(self.node)
        node.ends = dict(node.ends)
        node.ends[hub.VEC] -= 1
        report = copy.deepcopy(self.report)
        with self.assertRaisesRegex(ValueError, "FDE"):
            hub.replay(node, report, self.data)


if __name__ == "__main__":
    unittest.main()
