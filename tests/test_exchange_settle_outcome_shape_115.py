import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3919-exchange-settle-outcome-2c5bac0"
spec = importlib.util.spec_from_file_location("settle_shape", PACKET / "verify.py")
shape = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shape)


class SettlementShape115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = shape.base.load_image(expected=shape.TARGET)
        cls.target = cls.image.blob[cls.image.offset(shape.START):cls.image.offset(shape.END)]
        cls.records = json.loads((PACKET / "records.json").read_text())
        cls.rebuilt = bytes.fromhex((PACKET / "rebuilt.hex").read_text())

    def test_target_and_archive(self):
        observed = shape.target_observations(self.image, self.target)
        self.assertEqual(observed["vacant_insert_entry"], "0x26dc590")
        self.assertEqual(self.records["result"], "negative; no byte window")
        self.assertEqual([row["bytes"] for row in self.records["probes"]], [969, 1003])
        self.assertEqual(len(self.rebuilt), 1972)

    def test_rejects_target_call_corruption(self):
        changed = bytearray(self.target)
        changed[0x393] ^= 1
        with self.assertRaisesRegex(ValueError, "target call opcode"):
            shape.target_observations(self.image, bytes(changed))

    def test_rejects_memcmp_binding_corruption(self):
        changed = bytearray(self.target)
        changed[0x2AE] ^= 1
        with self.assertRaisesRegex(ValueError, "target RIP binding"):
            shape.target_observations(self.image, bytes(changed))

    def test_probe_shape_and_corruption_controls(self):
        for index, row in enumerate(self.records["probes"]):
            size = row["bytes"]
            body = self.rebuilt[:size] if index == 0 else self.rebuilt[969:]
            operands = [(op["offset"], op["kind"], None, op["symbol"], None)
                        for op in row["operand_symbols"]]
            shape.probe_observations(body, operands, row["variant"])
            renamed = list(operands)
            at = next(i for i, op in enumerate(renamed) if op[0] == row["insertion_offset"])
            renamed[at] = (*renamed[at][:3], "other", None)
            with self.assertRaises(ValueError):
                shape.probe_observations(body, renamed, row["variant"])


if __name__ == "__main__":
    unittest.main()
