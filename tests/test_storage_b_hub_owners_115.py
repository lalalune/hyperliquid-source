"""RE-009 #3910. Check real owner-map operands, including bytes hidden by relocation masks."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-b-hub-owners"
spec = importlib.util.spec_from_file_location("hub_owners_115", PACKET / "verify.py")
hub = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hub)


class HubOwners(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = hub.target()
        cls.report = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        cls.data = bytes.fromhex((PACKET / "rebuilt.hex").read_text(encoding='utf-8'))

    def test_registered_source(self):
        hub.replay(self.node, self.report, self.data)
        shard = "research/byte-windows/storage-b-hub-owners.json"
        registry = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        self.assertIn(shard, registry["shards"])
        windows = json.loads((ROOT / shard).read_text(encoding='utf-8'))["windows"]
        self.assertEqual(len(windows), 2)
        for i, win in enumerate(windows):
            row = self.report["records"][i]
            self.assertEqual(win["dependency"], "rust-alloc")
            self.assertEqual(win["start"], row["start"])
            prior = win["prior_candidate"]
            for field in ("id", "component", "dependency", "start", "end", "target_body_sha256"):
                self.assertEqual(prior[field], win[field])
            self.assertEqual(prior["source"]["body_sha256"], row["source_body_sha256"])
            self.assertEqual(prior["relocations"]["pointer"], ["records", i, "relocations"])
            self.assertIsNone(win.get("relocations"))
            src = win["source"]
            blob = (ROOT / src["path"]).read_bytes()
            body = blob[src["offset"]:][:src["length"]]
            self.assertEqual(src["body_sha256"], win["target_body_sha256"])
            self.assertEqual(body, self.node.read(row["start"], row["end"] - row["start"]))

    def test_each_byte_including_all_23_displacements(self):
        for row in self.report["records"]:
            a = row["start"]
            n = row["end"] - a
            j = row["source_offset"]
            source = bytearray(self.data[j:j+n])
            target = bytearray(self.node.read(a, n))
            for body in source, target:
                for k in range(n):
                    body[k] ^= 1
                    with self.assertRaises(ValueError):
                        hub.check_fields(self.node, row, source, target)
                    body[k] ^= 1

    def test_wrong_got_referent(self):
        node = copy.copy(self.node)
        node.got = dict(node.got)
        node.got[0x64E20C0] = 0x1696DB0
        with self.assertRaisesRegex(ValueError, "target GOT"):
            hub.replay(node, self.report, self.data)

    def test_handle_drop_is_not_directory_drop(self):
        node = copy.copy(self.node)
        node.got = dict(node.got)
        node.got[0x64E2100] = 0x1697B60
        with self.assertRaisesRegex(ValueError, "directory drop"):
            hub.context(node)

    def test_changed_separator_and_extent(self):
        report = copy.deepcopy(self.report)
        row = report["records"][0]
        row["relocations"][4]["literal"] = "c0015cc000"
        with self.assertRaisesRegex(ValueError, "template"):
            hub.replay(self.node, report, self.data)
        row["end"] -= 1
        with self.assertRaisesRegex(ValueError, "FDE"):
            hub.replay(self.node, report, self.data)
