"""RE-009 #3910. Bind the Rayon dispatch at the storage root boundary."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-b-root-dispatch"
spec = importlib.util.spec_from_file_location("storage_dispatch", PACKET / "verify.py")
jobs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jobs)


class RootDispatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = jobs.elf.target()
        cls.report = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        cls.data = bytes.fromhex((PACKET / "rebuilt.hex").read_text(encoding='utf-8'))

    def test_only_callback_credited(self):
        jobs.replay(self.node, self.report, self.data)
        shard = "research/byte-windows/storage-b-root-dispatch.json"
        registry = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        self.assertIn(shard, registry["shards"])
        win, = json.loads((ROOT / shard).read_text(encoding='utf-8'))["windows"]
        self.assertEqual(win["dependency"], "vendored-crates")
        self.assertEqual((win["start"], win["end"]), (jobs.ZIP, jobs.ZIP+137))
        want_sha = jobs.elf.sha(self.data[:137])
        orig = win
        while isinstance(orig, dict) and orig["source"]["body_sha256"] != want_sha and "prior_candidate" in orig:
            orig = orig["prior_candidate"]
        self.assertEqual(orig["source"]["body_sha256"], want_sha)
        self.assertEqual(orig["relocations"]["pointer"], ["records", 0, "relocations"])

    def test_flip_each_byte(self):
        for row in self.report["records"]:
            j, n = row["source_offset"], row["end"] - row["start"]
            src = bytearray(self.data[j:j+n])
            target = bytearray(self.node.read(row["start"], n))
            for body in src, target:
                for i in range(len(body)):
                    body[i] ^= 1
                    with self.assertRaises(ValueError):
                        jobs.check(self.node, row, src, target, self.report["linked"])
                    body[i] ^= 1

    def test_registry_replaced_by_worker_accessor(self):
        node = copy.copy(self.node)
        node.got = dict(node.got)
        node.got[0x64E4E70] = jobs.TLS
        with self.assertRaisesRegex(ValueError, "target binding"):
            jobs.replay(node, self.report, self.data)

    def test_different_call_target(self):
        report = copy.deepcopy(self.report)
        report["linked"][hex(jobs.BRIDGE)] += 16
        with self.assertRaisesRegex(ValueError, "callee"):
            jobs.replay(self.node, report, self.data)

    def test_panic_locations_and_negative_path_result(self):
        for k in (4, 7):
            report = copy.deepcopy(self.report)
            ref = report["records"][1]["relocations"][k]
            ref["source_location"]["line"] += 1
            with self.assertRaisesRegex(ValueError, "origin"):
                jobs.replay(self.node, report, self.data)
            ref["source_location"] = ref["target_location"]
            with self.assertRaisesRegex(ValueError, "negative path"):
                jobs.replay(self.node, report, self.data)

    def test_swapping_constructor_and_visit_fails(self):
        node = copy.copy(self.node)
        node.got = dict(node.got)
        table = int(self.report["target_descriptors"][0]["vtable"], 16)
        node.got[table+24], node.got[table+32] = node.got[table+32], node.got[table+24]
        with self.assertRaisesRegex(ValueError, "visitor bindings"):
            jobs.replay(node, self.report, self.data)
