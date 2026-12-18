"""Controls for the second #3906 lower-address L1Map proof."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3906-a-vote-support"
SPEC = importlib.util.spec_from_file_location("vote_support_115", PACKET / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class VoteSupport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = ROOT / "artifacts/node/115/hl-node"
        cls.node = proof.Image(path, True)
        cls.slot = proof.copy_slot(path)
        cls.body = (PACKET / "body.bin").read_bytes()
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.row, = cls.doc["records"]

    def test_exact_fde_and_registry(self):
        proof.verify_node(self.node, self.body, self.row, self.slot)
        proof.check_helpers(self.node)
        self.assertEqual(self.doc["target_sha256"], proof.shared.SHA)
        self.assertFalse(self.doc["identity"])
        self.assertIsNone(self.doc["total_function_windows"])
        index = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        self.assertEqual(index["shards"].count(proof.SHARD), 1)
        w, = json.loads((ROOT / proof.SHARD).read_bytes())["windows"]
        self.assertEqual((w["id"], w["start"], w["end"], w["component"]),
                         (proof.ID, proof.START, proof.END, "foundation"))
        self.assertEqual(w["source"]["body_sha256"], proof.digest(self.body))
        self.assertEqual(w["target_body_sha256"], self.row["target_body_sha256"])
        self.assertEqual(w["relocations"], {"path": w["evidence"], "pointer": ["records", 0, "relocations"]})
        for path, name in [(w["source"]["path"], "body.bin"), (w["evidence"], "records.json")]:
            self.assertEqual(ROOT / path, PACKET / name)
            self.assertEqual(index["evidence_sha256"][path], proof.digest((ROOT / path).read_bytes()))

    def test_every_source_byte_and_extent(self):
        for i in range(len(self.body)):
            bad = bytearray(self.body)
            bad[i] ^= 1
            with self.subTest(offset=i), self.assertRaises(ValueError):
                proof.verify_node(self.node, bad, self.row, self.slot)
        for bad in (self.body[:-1], self.body + b"\0"):
            with self.assertRaisesRegex(ValueError, "extent"):
                proof.verify_node(self.node, bad, self.row, self.slot)

    def test_mutated_bindings_and_mask(self):
        for i in range(7):
            row = copy.deepcopy(self.row)
            row["target_destinations"][i] += 1
            with self.subTest(field=i), self.assertRaisesRegex(ValueError, "references"):
                proof.verify_node(self.node, self.body, row, self.slot)
        for name, value in [("import", "memmove@GLIBC_2.14"), ("cfi_sha256", ""),
                            ("relocations", self.row["relocations"][:-1])]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                proof.verify_node(self.node, self.body, dict(self.row, **{name: value}), self.slot)
        with self.assertRaisesRegex(ValueError, "memcpy"):
            proof.verify_node(self.node, self.body, self.row, self.slot + 8)
        with patch.dict(self.node.relative, {proof.shared.SLOT: proof.shared.PANIC + 1}):
            with self.assertRaisesRegex(ValueError, "GOT"):
                proof.verify_node(self.node, self.body, self.row, self.slot)

    def test_caller_edges_and_layout(self):
        original = self.node.read
        for address in [0x28b146a, 0x28b1477, 0x28b147c, 0x28b14c8, 0x28b14d4, 0x28b14fa, 0x28b1505]:
            def corrupted(va, length, section):
                data = original(va, length, section)
                return data[:-1] + bytes([data[-1] ^ 1]) if va == address else data
            with self.subTest(pc=address), patch.object(self.node, "read", corrupted):
                with self.assertRaisesRegex(ValueError, "caller"):
                    proof.check_caller(self.node)
