"""Static controls for node #115 base/src/l1_map/entry.rs:64:17."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3906-a-sequenced-entry"
SPEC = importlib.util.spec_from_file_location("sequenced_entry_115", PACKET / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class SequencedEntry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = proof.Image(ROOT / "artifacts/node/115/hl-node", True)
        cls.src = (PACKET / "body.bin").read_bytes()
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.row, = cls.doc["records"]

    def test_registered_source_and_fde(self):
        proof.verify_node(self.node, self.src, self.row)
        self.assertEqual(self.doc["target_sha256"], proof.SHA)
        self.assertFalse(self.doc["identity"])
        self.assertIsNone(self.doc["total_function_windows"])
        index = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        self.assertEqual(index["shards"].count(proof.SHARD), 1)
        w, = json.loads((ROOT / proof.SHARD).read_bytes())["windows"]
        self.assertEqual((w["id"], w["start"], w["end"], w["component"]),
                         (proof.ID, proof.START, proof.END, "foundation"))
        self.assertEqual(w["source"]["body_sha256"], proof.digest(self.src))
        self.assertEqual(w["target_body_sha256"], self.row["target_body_sha256"])
        self.assertEqual(w["relocations"], {"path": w["evidence"], "pointer": ["records", 0, "relocations"]})
        for path, name in [(w["source"]["path"], "body.bin"), (w["evidence"], "records.json")]:
            self.assertEqual(ROOT / path, PACKET / name)
            self.assertEqual(index["evidence_sha256"][path], proof.digest((ROOT / path).read_bytes()))

    def test_each_byte_including_all_displacements(self):
        for i in range(len(self.src)):
            bad = bytearray(self.src)
            bad[i] ^= 1
            with self.subTest(offset=i), self.assertRaises(ValueError):
                proof.verify_node(self.node, bad, self.row)

    def test_target_retargeting(self):
        for i, _ in proof.FIELDS:
            body = bytearray(self.node.body(proof.START))
            body[i] ^= 1
            with self.subTest(offset=i), self.assertRaisesRegex(ValueError, "destination"):
                proof.validate_body(body, proof.START, self.row["target_destinations"])

    def test_extent_unwind_and_bindings(self):
        for key in ["start", "end", "got_pointee"]:
            with self.subTest(field=key), self.assertRaises(ValueError):
                proof.verify_node(self.node, self.src, dict(self.row, **{key: self.row[key] + 1}))
        for src in (self.src[:-1], self.src + b"\0"):
            with self.assertRaisesRegex(ValueError, "extent"):
                proof.verify_node(self.node, src, self.row)
        for key in ["relocations", "target_destinations", "source_destinations"]:
            bad = copy.deepcopy(self.row)
            bad[key].pop()
            with self.subTest(field=key), self.assertRaises(ValueError):
                proof.verify_node(self.node, self.src, bad)
        with patch.object(self.node, "cfi", return_value=b""), self.assertRaisesRegex(ValueError, "unwind"):
            proof.verify_node(self.node, self.src, self.row)
        with patch.dict(self.node.relative, {proof.SLOT: proof.PANIC + 1}), self.assertRaisesRegex(ValueError, "GOT"):
            proof.verify_node(self.node, self.src, self.row)
        with patch.object(self.node, "location", return_value=(proof.PATH, 64, 18)), self.assertRaisesRegex(ValueError, "location"):
            proof.verify_node(self.node, self.src, self.row)

    def test_different_literal_and_callee(self):
        original = self.node.read
        for address, reason in [(proof.MESSAGE, "message"), (proof.TREE, "callee"),
                                (proof.RING, "callee"), (proof.PANIC, "callee")]:
            def corrupted(va, length, section):
                data = original(va, length, section)
                return bytes([data[0] ^ 1]) + data[1:] if va == address else data
            with self.subTest(address=address), patch.object(self.node, "read", corrupted):
                with self.assertRaisesRegex(ValueError, reason):
                    proof.verify_node(self.node, self.src, self.row)
