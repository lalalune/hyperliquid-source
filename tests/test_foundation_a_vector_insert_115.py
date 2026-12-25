"""Static controls for RE-001-i3906-a-vector-insert."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3906-a-vector-insert"
SPEC = importlib.util.spec_from_file_location("vector_insert_115", PACKET / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class VectorInsert(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = proof.Image(ROOT / "artifacts/node/115/hl-node", True)
        cls.body = (PACKET / "body.bin").read_bytes()
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.row, = cls.doc["records"]

    def test_complete_fde_and_registry(self):
        proof.verify_node(self.node, self.body, self.row)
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

    def test_retargeting_and_collapsed_cleanup(self):
        for i, _ in proof.FIELDS:
            body = bytearray(self.node.body(proof.START))
            body[i] ^= 1
            original = self.node.body
            with self.subTest(field=i), patch.object(
                    self.node, "body", lambda pc: body if pc == proof.START else original(pc)):
                with self.assertRaisesRegex(ValueError, "target references"):
                    proof.verify_node(self.node, self.body, self.row)
        merged = proof.DEST.copy()
        merged[11] = merged[9]
        with self.assertRaisesRegex(ValueError, "merged drop"):
            proof.bindings(self.node, merged, proof.shared.PANIC, proof.CLEANUP)

    def test_got_literals_plt_and_unwind(self):
        for slot in (proof.shared.SLOT, proof.CLEANUP_SLOT, proof.PERSONALITY_SLOT):
            with self.subTest(slot=slot), patch.dict(self.node.relative, {slot: self.node.relative[slot] + 1}):
                with self.assertRaises(ValueError):
                    proof.verify_node(self.node, self.body, self.row)
        frame = self.node.fdes[proof.START]
        original = self.node.read
        for address in (proof.shared.MESSAGE, proof.shared.LOCATION + 8, proof.RESUME,
                        frame["fde"], frame["lsda"], frame["cie"], proof.LOOKUP_DROP, proof.REPLACE_DROP):
            def corrupted(va, length, section):
                data = original(va, length, section)
                return data[:-1] + bytes([data[-1] ^ 1]) if va == address else data
            with self.subTest(address=address), patch.object(self.node, "read", corrupted):
                with self.assertRaises(ValueError):
                    proof.verify_node(self.node, self.body, self.row)

    def test_reject_modified_record(self):
        for key, value in [("end", proof.END - 1), ("relocations", self.row["relocations"][:-1]),
                           ("source_va", self.row["source_va"] + 1), ("target_destinations", []),
                           ("callee_sha256", {}), ("source_unwind", dict(self.row["source_unwind"], lsda=""))]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                proof.verify_node(self.node, self.body, dict(self.row, **{key: value}))
