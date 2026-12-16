"""RE-010 selector, error write and shared-tail controls."""
import importlib.util
import json
from pathlib import Path
import unittest
import os

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-asset-and-vault-handlers"
SPEC = importlib.util.spec_from_file_location("asset_and_vault", PACKET / "verify.py")
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)


class AssetAndVaultHandlers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packet = json.loads((PACKET / "records.json").read_text())
        cls.raw = bytes.fromhex((PACKET / "rebuilt.hex").read_text())

    def test_full_comparisons(self):
        h.verify()
        diffs = {r["index"]: len(r["comparison"]["non_relocation_difference_offsets"])
                 for r in self.packet["records"]}
        self.assertEqual(diffs, {37: 374, 38: 373, 39: 374, 43: 0, 89: 373, 90: 5})

    def test_corrupted_selector_copies_and_call_sites(self):
        with h.d.NODE.open("rb") as node:
            for row in self.packet["records"]:
                i, start = row["index"], row["start"]
                size, pos = row["end"] - start, row["source_offset"]
                node.seek(row["file_offset"])
                target = node.read(size)
                rel = row["relocations"]
                obj = self.raw[pos:pos+size]
                sink = row["linked_operands"][8]
                with self.subTest(index=i):
                    for slot in (5, 6, 7, 8):
                        wrong = bytearray(target)
                        wrong[rel[slot]["offset"]] ^= 1
                        with self.assertRaisesRegex(ValueError, "linked operand"):
                            h.check(i, row["name"], start, obj, wrong, rel, sink)

                    insns = list(h.d.decode(target, 0).values())

                    def damage(at, message):
                        wrong = bytearray(target)
                        wrong[at] ^= 1
                        with self.assertRaisesRegex(ValueError, message):
                            h.check(i, row["name"], start, obj, wrong, rel, sink)

                    if i in h.ASSETS:
                        call = next(n for n, ins in enumerate(insns)
                                    if ins.address == rel[5]["offset"] - 1)
                        # Change the selected asset and iterator end independently.
                        damage(insns[call-6].address - 1, "asset iterator")
                        damage(insns[call-4].address - 4, "asset iterator")
                        # Shift the scratch copy past the end of the 30-byte area.
                        store, = (ins for ins in insns if ins.op_str == "xmmword ptr [rsp + 0x10e], xmm1")
                        damage(store.address + store.size - 4, "scratch destination")
                        branch = insns[call+3]
                        first = int(branch.op_str, 0)
                        tag = next(ins for ins in insns if ins.address > first and
                                   ins.op_str == "word ptr [rbx + 0x10], ax")
                        damage(tag.address + tag.size - 1, "forwarded tag")
                    elif i == 90:
                        damage(0x439, "shared tail")
                    elif i == 43:
                        read, = (ins for ins in insns if ins.op_str == "rax, qword ptr [rcx + 0xe]")
                        damage(read.address + read.size - 1, "qualification changed")



class ActionDispatchAssetAndVault115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-asset-and-vault-handlers', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.destinations(True, True)
        with self.assertRaises(ValueError):
            tool.compile_handlers(_S('/nonexistent'))
        with self.assertRaises(ValueError):
            tool.verify(write=1)
        self.assertEqual(tool.destinations(37, 0x123)[8], 0x123)

