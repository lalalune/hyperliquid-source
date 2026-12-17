"""Corruption controls for the four #115 ABCI serialization callers."""
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-node115-abci-closure/named-checkpoint"
spec = importlib.util.spec_from_file_location("abci_checkpoint_frame", PACKET / "verify.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)


class NamedCheckpoint(unittest.TestCase):
    def test_replay(self):
        model.verify(json.loads((PACKET / "records.json").read_bytes()),
                     (PACKET / "index-values.rmp").read_bytes())

    def test_vector_configuration_and_call_are_distinct(self):
        target = model.elf.Target()
        for start in model.WRITERS:
            raw = target.body(start)
            row = model.wrapper(target, start, raw)
            for label, delta in (("vector_store", 5), ("option_store", 7), ("call", 1)):
                with self.subTest(start=hex(start), label=label):
                    bad = bytearray(raw)
                    bad[int(row[label], 16) - start + delta] ^= 1
                    with self.assertRaises(ValueError):
                        model.wrapper(target, start, bytes(bad))

    def test_missing_aux_and_misordered_keys(self):
        rows = json.loads((model.KEYS / "records.json").read_bytes())
        with self.assertRaises(ValueError):
            model.frame(rows[:16] + rows[17:])
        rows[0], rows[1] = rows[1], rows[0]
        with self.assertRaises(ValueError):
            model.frame(rows)

    def test_short_and_long_key_markers(self):
        fixture = (PACKET / "index-values.rmp").read_bytes()
        self.assertIn(b"\xa3aux\x90\xa9perp_dexs\x10", fixture)
        self.assertIn(b"\xd9\x33cancel_aggressive_orders_at_open_interest_cap_guard", fixture)
        self.assertEqual(fixture[-5:], b"\xa3msc\x49")
