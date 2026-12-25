"""Corruption controls for the lower-address lazy comparison entry."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3906-a-comparison-entry"
SPEC = importlib.util.spec_from_file_location("comparison_entry_115", PACKET / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class ComparisonEntry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = ROOT / "artifacts/node/115/hl-node"
        cls.node = proof.Image(path, True)
        cls.body = (PACKET / "body.bin").read_bytes()
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.row, = cls.doc["records"]

    def test_exact_fde_and_registry(self):
        proof.verify_node(self.node, self.body, self.row)
        proof.check_helpers(self.node)
        self.assertEqual(self.doc["target_sha256"], proof.shared.SHA)
        self.assertFalse(self.doc["identity"])
        self.assertIsNone(self.doc["total_function_windows"])
        index = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        self.assertEqual(index["shards"].count(proof.SHARD), 1)
        w, = json.loads((ROOT / proof.SHARD).read_bytes())["windows"]
        w = w.get("prior_candidate") or w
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
                proof.verify_node(self.node, bad, self.row)
        for bad in (self.body[:-1], self.body + b"\0"):
            with self.assertRaisesRegex(ValueError, "extent"):
                proof.verify_node(self.node, bad, self.row)

    def test_mutated_bindings_and_mask(self):
        for i in range(7):
            row = copy.deepcopy(self.row)
            row["target_destinations"][i] += 1
            with self.subTest(field=i), self.assertRaisesRegex(ValueError, "references"):
                proof.verify_node(self.node, self.body, row)
        for name, value in [("target_got", [proof.RESOLVE + 1, proof.shared.PANIC]),
                            ("cfi_sha256", ""), ("callee_sha256", {}),
                            ("relocations", self.row["relocations"][:-1])]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                proof.verify_node(self.node, self.body, dict(self.row, **{name: value}))
        for slot in (proof.SLOT, proof.shared.SLOT):
            with patch.dict(self.node.relative, {slot: self.node.relative[slot] + 1}):
                with self.assertRaisesRegex(ValueError, "GOT"):
                    proof.verify_node(self.node, self.body, self.row)

    def test_comparison_order_and_literals(self):
        original = self.node.read
        for address in [site for site, _ in proof.FOLDS] + [
                proof.shared.MESSAGE, proof.shared.LOCATION + 8]:
            def corrupted(va, length, section):
                data = original(va, length, section)
                return data[:-1] + bytes([data[-1] ^ 1]) if va == address else data
            with self.subTest(pc=address), patch.object(self.node, "read", corrupted):
                with self.assertRaisesRegex(ValueError, "fold|message|location"):
                    proof.verify_node(self.node, self.body, self.row)
