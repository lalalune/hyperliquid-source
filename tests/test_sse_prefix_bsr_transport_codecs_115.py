import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
import transport_peer_json_115  # noqa: E402

MODS = (transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115, transport_peer_json_115,)
CHECK_7E = {'transport_hpack_decode_115', 'transport_hpack_encode_115', 'transport_lz4_compress_115', 'transport_peer_json_115'}
CHECK_58 = {'transport_hpack_decode_115': (88, 'addsd'), 'transport_hpack_encode_115': (88, 'addsd'), 'transport_lz4_compress_115': (88, 'addsd'), 'transport_peer_json_115': (88, 'addsd')}
CHECK_BSR = {'transport_hpack_decode_115', 'transport_lz4_compress_115', 'transport_peer_json_115'}


def _reader(raw):
    buf = bytes(raw) + b"\x90" * 16
    return lambda va, n: buf[va - 0x1000:va - 0x1000 + n]


class TestSsePrefixPrecedenceAndBsr(unittest.TestCase):
    def test_66_f2_0f_70_pshuflw_precedence(self):
        for mod in MODS:
            # 66 F2 0F 70 C1 1B -> F2 overrides 66 -> pshuflw xmm0, xmm1, 0x1b
            row = mod.decode(_reader(b"\x66\xf2\x0f\x70\xc1\x1b"), 0x1000)
            self.assertEqual(row.op, "pshuflw", mod.__name__)

    def test_66_f2_0f_scalar_arith_precedence(self):
        for mod in MODS:
            if mod.__name__ not in CHECK_58:
                continue
            byte_op, want_op = CHECK_58[mod.__name__]
            raw = bytes([0x66, 0xF2, 0x0F, byte_op, 0xC1])
            row = mod.decode(_reader(raw), 0x1000)
            self.assertEqual(row.op, want_op, mod.__name__)
            self.assertEqual(row.width, 8, mod.__name__)

    def test_66_f3_0f_7e_movq_precedence(self):
        for mod in MODS:
            if mod.__name__ not in CHECK_7E:
                continue
            # 66 F3 0F 7E C1 -> F3 overrides 66 -> movq xmm0, xmm1 (8-byte load)
            row = mod.decode(_reader(b"\x66\xf3\x0f\x7e\xc1"), 0x1000)
            self.assertEqual(row.op, "movq", mod.__name__)
            self.assertEqual(row.a, ("x", 0), mod.__name__)
            self.assertEqual(row.b, ("x", 1), mod.__name__)
            self.assertEqual(row.width, 8, mod.__name__)

    def test_bsr_zero_sets_zf_and_preserves_dst(self):
        for mod in MODS:
            if mod.__name__ not in CHECK_BSR:
                continue
            row = mod.decode(_reader(b"\x48\x0f\xbd\xc1"), 0x1000)  # bsr rax, rcx
            self.assertEqual(row.op, "bsr", mod.__name__)
            m = mod.Machine.__new__(mod.Machine)
            m.regs = [0] * 16
            m.regs[0] = 0x1122334455667788
            m.regs[1] = 0
            m.zf = False
            m.step(row)
            self.assertTrue(m.zf, mod.__name__)
            self.assertEqual(m.regs[0], 0x1122334455667788, mod.__name__)


if __name__ == "__main__":
    unittest.main()
