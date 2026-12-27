"""Operand prediction controls for the transaction pair formatter."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-tx-pair-placement-115"
spec = importlib.util.spec_from_file_location("tx_pair_placement", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 binary required")
class Placement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.raw, cls.fields = v.inputs()
        cls.expected = (PACKET / "linked.bin").read_bytes()

    def test_replay(self):
        linked, record = v.calculate(self.image)
        self.assertEqual(linked, self.expected)
        self.assertEqual(record, v.read(PACKET / "records.json"))
        self.assertEqual((record["raw_equal_before"], record["raw_equal_after"]), (875, 965))

    def test_withheld_body(self):
        # Read the peer and callee bodies normally, but blank the entire formatter.
        start = self.image._offset(".text", v.START)
        data = bytearray(self.image.data)
        data[start:start+965] = bytes(965)
        with patch.object(self.image, "data", data):
            self.assertEqual(self.image.body(v.START, 965), bytes(965))
            linked, _ = v.link(self.raw, self.fields, v.bindings(self.image))
        self.assertEqual(linked, self.expected)

    def test_wrong_destination(self):
        resolve = v.bindings(self.image)

        def wrong(kind, symbol):
            addr, reason = resolve(kind, symbol)
            return addr + (8 if symbol == "memcpy" else 0), reason

        linked, _ = v.link(self.raw, self.fields, wrong)
        self.assertEqual([i for i, (x, y) in enumerate(zip(self.expected, linked)) if x != y], [494, 795])

    def test_nonzero_placeholder(self):
        raw = bytearray(self.raw)
        raw[self.fields[0][0]] = 1
        with self.assertRaisesRegex(ValueError, "invalid relocation"):
            v.link(raw, self.fields, None)

    def test_missing_field(self):
        with self.assertRaisesRegex(ValueError, "count"):
            v.link(self.raw, self.fields[:-1], None)

    def test_repeat_field(self):
        with self.assertRaisesRegex(ValueError, "invalid relocation"):
            v.link(self.raw, [self.fields[0]] + self.fields[:-1], lambda *_: (0, "test"))

    def test_registry(self):
        rows = v.read(v.WINDOWS / "swarm-unknown-small-1226.json")["windows"]
        row, = [r for r in rows if r["start"] == v.START]
        self.assertEqual(row["source"]["body_sha256"], v.digest(self.expected))
        self.assertEqual(row["prior_candidate"]["source"]["body_sha256"], v.digest(self.raw))
        self.assertEqual(row["prior_candidate"]["relocations"]["pointer"], ["models", 0, "fields"])
        self.assertFalse(row.get("relocations"))


if __name__ == "__main__":
    unittest.main()
