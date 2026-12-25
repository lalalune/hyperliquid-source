import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402

MODULES = (staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115)


def decode(module, code):
    data = bytes(code) + b"\x90" * 16
    return module.decode(lambda va, n: data[:n], 0x1000)


class PmovmskbTests(unittest.TestCase):
    def test_pmovmskb_rejects_memory_source(self):
        for module in MODULES:
            for code in ([0x66, 0x0F, 0xD7, 0x00], [0x66, 0x0F, 0xD7, 0x45, 0x00],
                         [0x66, 0x0F, 0xD7, 0x05, 0, 0, 0, 0]):
                with self.assertRaises(module.EvidenceError):
                    decode(module, code)

    def test_pmovmskb_register_source_still_decodes(self):
        for module in MODULES:
            row = decode(module, [0x66, 0x0F, 0xD7, 0xC0])
            self.assertEqual((row.op, row.a, row.b, row.width), ("pmovmskb", ("r", 0), ("x", 0), 4))
            row = decode(module, [0x66, 0x0F, 0xD7, 0xCA])
            self.assertEqual((row.op, row.a, row.b, row.width), ("pmovmskb", ("r", 1), ("x", 2), 4))


if __name__ == "__main__":
    unittest.main()
