import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re007_oracle_dispatch_115  # noqa: E402
import re007_oracle_sum_115  # noqa: E402
import re008_listener_chan_115  # noqa: E402
import re19_json_number_tail_115  # noqa: E402

MODULES = (re007_oracle_dispatch_115, re007_oracle_sum_115, re008_listener_chan_115, re19_json_number_tail_115)


def decode(module, code):
    data = bytes(code) + b"\x90" * 16
    return module.decode(lambda va, n: data[:n], 0x1000)


class MovmskpdTests(unittest.TestCase):
    def test_movmskpd_rejects_memory_source(self):
        for module in MODULES:
            for code in ([0x66, 0x0F, 0x50, 0x00], [0x66, 0x0F, 0x50, 0x45, 0x00],
                         [0x66, 0x0F, 0x50, 0x05, 0, 0, 0, 0]):
                with self.assertRaises(module.EvidenceError):
                    decode(module, code)

    def test_movmskpd_register_source_still_decodes(self):
        for module in MODULES:
            row = decode(module, [0x66, 0x0F, 0x50, 0xC0])
            self.assertEqual((row.op, row.a, row.b, row.width), ("movmskpd", ("r", 0), ("x", 0), 4))
            row = decode(module, [0x66, 0x0F, 0x50, 0xCA])
            self.assertEqual((row.op, row.a, row.b, row.width), ("movmskpd", ("r", 1), ("x", 2), 4))


if __name__ == "__main__":
    unittest.main()
