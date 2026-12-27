"""Replay of RE-001-node115-block-sink-and-result-take: the stored bodies against node #115, and corrupted copies that must be rejected."""

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-block-sink-and-result-take"


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 binary required")
class PacketReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("block_sink_and_result_take_verify", PACKET / "verify.py")
        cls.verify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.verify)
        cls.node = cls.verify.Node()

    def test_stored_bodies_equal_the_node(self):
        records, functions = self.verify.load()
        self.verify.replay(self.node, records, functions)
        self.assertEqual([m["address"] for m in records["models"]], ["0x3fbb420", "0x3f10ac0"])

    def test_corrupted_inputs_are_rejected(self):
        self.verify.controls(self.node)

    def test_every_byte_outside_the_fields_counts(self):
        for case, function in zip(self.verify.DOC["cases"], self.verify.load()[1]):
            body = function["body"]
            fields = {r["offset"] + i for r in function["rel"] for i in range(-12 if r["kind"] in (19, 22, 23) else 0, 4)}
            for offset in range(0, len(body), 61):
                if offset in fields:
                    continue
                function["body"] = body[:offset] + bytes([body[offset] ^ 1]) + body[offset + 1:]
                with self.assertRaises(SystemExit):
                    self.verify.compare(self.node, case, function)


if __name__ == "__main__":
    unittest.main()
