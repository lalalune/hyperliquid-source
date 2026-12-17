"""RE-009 #3910. Storage capture must discard the result before retained inputs."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-b-root-result"
spec = importlib.util.spec_from_file_location("storage_result", PACKET / "verify.py")
result = importlib.util.module_from_spec(spec)
spec.loader.exec_module(result)


class StorageRootResult(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = result.elf.target()
        cls.report = json.loads((PACKET / "records.json").read_text())
        cls.data = bytes.fromhex((PACKET / "rebuilt.hex").read_text())

    def test_result_is_independent_callee_evidence_only(self):
        result.replay(self.node, self.report, self.data)
        registry = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertNotIn("research/byte-windows/storage-b-root-result.json", registry["shards"])
        for row in self.report["records"]:
            self.assertEqual(self.node.ends[row["start"]], row["end"])
            self.assertEqual(len(row["relocations"]), 6)

    def test_flip_each_byte_including_displacements(self):
        for row in self.report["records"]:
            j = row["source_offset"]
            src = bytearray(self.data[j:j+209])
            target = bytearray(self.node.read(row["start"], 209))
            for body in src, target:
                for i in range(len(body)):
                    body[i] ^= 1
                    with self.assertRaises(ValueError):
                        result.check(self.node, row, src, target, self.report["records"][1]["source_va"])
                    body[i] ^= 1

    def test_swapped_got_binding(self):
        node = copy.copy(self.node)
        node.got = dict(node.got)
        node.got[0x64DF4A0] = node.got[0x64DF4C0]
        with self.assertRaisesRegex(ValueError, "target binding"):
            result.replay(node, self.report, self.data)

    def test_wrong_recursive_call_even_with_consistent_displacement(self):
        report = copy.deepcopy(self.report)
        row = report["records"][0]
        field = row["relocations"][0]
        field["source_operand"] = field["source_destination"] = row["source_va"]
        data = bytearray(self.data)
        offset = field["offset"]
        data[offset:offset+4] = (-offset-4).to_bytes(4, "little", signed=True)
        with self.assertRaisesRegex(ValueError, "row recursion"):
            result.replay(self.node, report, data)

    def test_dispatch_and_unwind_control(self):
        for va in (0x4e34969, 0x4e3567e):
            node = copy.copy(self.node)
            def changed(addr, n):
                data = self.node.read(addr, n)
                return bytes([data[0] ^ 1]) + data[1:] if addr == va else data
            node.read = changed
            with self.assertRaisesRegex(ValueError, "dispatch status|conditional input"):
                result.callers(node)
