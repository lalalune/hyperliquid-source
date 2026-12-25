import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re007_oracle_sum_115  # noqa: E402
import re008_listener_chan_115  # noqa: E402
import re19_json_number_tail_115  # noqa: E402
import ripemd160_precompile_115  # noqa: E402

MODULES = (re007_oracle_sum_115, re008_listener_chan_115, re19_json_number_tail_115, ripemd160_precompile_115,)


def decode(module, code):
    data = bytes(code) + b"\x90" * 16
    return module.decode(lambda va, n: data[:n], 0x1000)


class MovhlpsMovlhpsTests(unittest.TestCase):
    def test_register_forms_decode_as_movhlps_movlhps(self):
        for module in MODULES:
            row = decode(module, [0x0F, 0x12, 0xC8])
            self.assertEqual((row.op, row.a, row.b, row.width), ("movhlps", ("x", 1), ("x", 0), 8))
            row = decode(module, [0x0F, 0x16, 0xC8])
            self.assertEqual((row.op, row.a, row.b, row.width), ("movlhps", ("x", 1), ("x", 0), 8))

    def test_memory_forms_still_decode_as_movlps_movhps(self):
        for module in MODULES:
            row = decode(module, [0x0F, 0x12, 0x00])
            self.assertEqual((row.op, row.a, row.width), ("movlps", ("x", 0), 8))
            self.assertEqual(row.b[0], "m")
            row = decode(module, [0x0F, 0x16, 0x00])
            self.assertEqual((row.op, row.a, row.width), ("movhps", ("x", 0), 8))
            self.assertEqual(row.b[0], "m")


if __name__ == "__main__":
    unittest.main()
