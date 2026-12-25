import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402

MODULES = ((staking_snapshot_members115, True, True), (staking_validator_nested_key115, True, True), (staking_validator_reference115, True, True), (staking_validator_snapshot115, True, True),)


def decode(module, code):
    data = bytes(code) + b"\x90" * 16
    return module.decode(lambda va, n: data[:n], 0x1000)


class VectorShiftTests(unittest.TestCase):
    def test_shift_rejects_memory_destination(self):
        for module, has72, has73 in MODULES:
            codes = []
            if has72:
                codes += [[0x66, 0x0F, 0x72, 0x20, 5], [0x66, 0x0F, 0x72, 0x30, 5],
                          [0x66, 0x0F, 0x72, 0x65, 0, 5]]
            if has73:
                codes += [[0x66, 0x0F, 0x73, 0x10, 5], [0x66, 0x0F, 0x73, 0x55, 0, 5]]
            for code in codes:
                with self.assertRaises(module.EvidenceError):
                    decode(module, code)

    def test_shift_register_destination_still_decodes(self):
        for module, has72, has73 in MODULES:
            if has72:
                row = decode(module, [0x66, 0x0F, 0x72, 0xE0, 5])
                self.assertEqual((row.op, row.a, row.b, row.width), ("psrad", ("x", 0), ("i", 5), 16))
                row = decode(module, [0x66, 0x0F, 0x72, 0xF2, 5])
                self.assertEqual((row.op, row.a, row.b, row.width), ("pslld", ("x", 2), ("i", 5), 16))
            if has73:
                row = decode(module, [0x66, 0x0F, 0x73, 0xD0, 5])
                self.assertEqual((row.op, row.a, row.b, row.width), ("psrlq", ("x", 0), ("i", 5), 16))


if __name__ == "__main__":
    unittest.main()
