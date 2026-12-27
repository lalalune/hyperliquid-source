import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import funding_premium115  # noqa: E402
import funding_rate115  # noqa: E402

MODULES = (funding_premium115, funding_rate115)


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


def run(module, code, mask, left, right):
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.xmm[0] = mask
    machine.xmm[1] = left
    machine.xmm[2] = right
    machine.step(decode(module, code))
    return machine.xmm[1]


class BlendvTests(unittest.TestCase):
    def test_decode_register_memory_and_extended(self):
        for module in MODULES:
            for code, op in (("660f3810ca", "pblendvb"),
                             ("660f3814ca", "blendvps"),
                             ("660f3815ca", "blendvpd")):
                row = decode(module, code)
                self.assertEqual((row.op, row.size, row.width, row.a, row.b),
                                 (op, 5, 16, ("x", 1), ("x", 2)))
            row = decode(module, "660f381018")  # pblendvb xmm3, [rax]
            self.assertEqual((row.size, row.a), (5, ("x", 3)))
            self.assertEqual(row.b[0], "m")
            row = decode(module, "66450f3814ca")  # REX.R + REX.B
            self.assertEqual((row.size, row.a, row.b), (6, ("x", 9), ("x", 10)))
            # The 66 prefix is mandatory; F2/F3 forms are not blends.
            for bad in ("0f3810ca", "f20f3814ca", "f3660f3815ca"):
                with self.assertRaises(module.EvidenceError):
                    decode(module, bad)

    def test_execute_lane_select_from_xmm0_mask(self):
        for module in MODULES:
            # Byte lanes: mask sign bits pick bytes 0 and 2 from source.
            mask = 0x80 | (0x80 << 16)
            self.assertEqual(
                run(module, "660f3810ca", mask,
                    0x11111111111111111111111111111111,
                    0x22222222222222222222222222222222),
                0x11111111111111111111111111221122)
            # Dword lanes: only lane 1 selected (sign bit 63).
            self.assertEqual(
                run(module, "660f3814ca", 1 << 63,
                    0xAAAAAAAA_BBBBBBBB_CCCCCCCC_DDDDDDDD,
                    0x11111111_22222222_33333333_44444444),
                0xAAAAAAAA_BBBBBBBB_33333333_DDDDDDDD)
            # Qword lanes: high lane selected, low kept; zero mask keeps
            # the destination, all-ones mask takes the whole source.
            self.assertEqual(
                run(module, "660f3815ca", 1 << 127,
                    0xAAAAAAAAAAAAAAAA_BBBBBBBBBBBBBBBB,
                    0x1111111111111111_2222222222222222),
                0x1111111111111111_BBBBBBBBBBBBBBBB)
            self.assertEqual(
                run(module, "660f3810ca", 0, 0x1234, 0x5678), 0x1234)
            self.assertEqual(
                run(module, "660f3814ca", (1 << 128) - 1, 0x1234, 0x5678),
                0x5678)


if __name__ == "__main__":
    unittest.main()
