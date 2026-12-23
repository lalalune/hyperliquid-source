import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import bridge_eth_event_wire_115 as wire  # noqa: E402


class NonUtf8BytesKey(unittest.TestCase):
    def test_unknown_nonutf8_bytes_field_ignored_in_eth_event_id(self):
        rows = [(wire.wrap(k), wire.wrap(v)) for k, v in
                (("b", 1), ("t", 2), ("e", "Deposit"), ("i", 3), ("h", wire.HASH))]
        rows.append((wire.Con(wire.BYTES, b"\xff\xfe"), wire.wrap(1)))
        self.assertEqual(wire.spec_id(wire.Con(wire.MAP, rows), "m"),
                         [1, 2, 0, 3, wire.HASH])

    def test_nonutf8_bytes_variant_and_denied_field_are_lossy_errors(self):
        with self.assertRaises(wire.Bad) as ctx:
            wire.spec_variant(wire.Con(wire.BYTES, b"\xff"), "m")
        self.assertIn("unknown variant `\ufffd`", str(ctx.exception))
        with self.assertRaises(wire.Bad) as ctx:
            wire.spec_action(wire.map_of((wire.Con(wire.BYTES, b"\xff"), 1)), "m")
        self.assertIn("unknown field `\ufffd`", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
