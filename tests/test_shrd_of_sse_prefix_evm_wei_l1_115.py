import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_l1_transfer_json_115 as l1  # noqa: E402
import evm_wei_user_record_115 as wei  # noqa: E402

MODULES = (wei, l1)
VA = 0x400000
BASE = 0x10000


def make_machine(target):
    m = target.Machine.__new__(target.Machine)
    m.image = None
    m.override = {}
    m.cache = {}
    m.regs = [0] * 16
    m.xmm = [0] * 16
    m.zf = m.sf = m.cf = m.pf = m.of = False
    m.regions = []
    m.stubs = {}
    m.words = {}
    m.steps = 0
    m.writes = set()
    m.stops = {}
    buf = m.add_region(BASE, 0x1000)
    for i in range(len(buf)):
        buf[i] = i & 0xFF
    return m, buf


def run(target, code, setup=None):
    m, buf = make_machine(target)
    if setup:
        setup(m, buf)
    m.cache = {VA: target.decode(bytes(code) + b"\x90" * 16, VA)}
    m.step(VA)
    return m, buf


class ShrdOfSsePrefixTests(unittest.TestCase):
    def test_shrd_count1_of_is_a_sign_change(self):
        for target in MODULES:
            for a, b, want_of in ((1 << 63, 1, False), (0, 1, True),
                                  (1 << 63, 0, True), (0, 0, False)):
                with self.subTest(target=target.__name__, a=hex(a), b=b):
                    m, _ = run(target, b"\x48\x0f\xac\xd8\x01",
                               lambda m, buf, a=a, b=b: m.regs.__setitem__(slice(0, 4),
                                   [a, 0, 0, b]))
                    self.assertEqual(m.regs[0], (a >> 1) | (b << 63))
                    self.assertIs(m.of, want_of)
            # SHLD count-1 control: OF = CF xor result MSB.
            m, _ = run(target, b"\x48\x0f\xa4\xd8\x01",
                       lambda m, buf: m.regs.__setitem__(0, 1 << 62))
            self.assertEqual(m.regs[0], 1 << 63)
            self.assertFalse(m.cf)
            self.assertTrue(m.of)

    def test_xorps_movaps_prefix_and_alignment(self):
        for target in MODULES:
            for code in (b"\xf3\x0f\x57\xc8", b"\xf2\x0f\x57\xc8",
                         b"\xf2\x0f\x28\xc8", b"\xf3\x0f\x29\xc8"):
                with self.subTest(target=target.__name__, code=code.hex()):
                    with self.assertRaises(target.ToolError):
                        run(target, code)
            for code in (b"\x0f\x57\x00", b"\x0f\x28\x00", b"\x66\x0f\x28\x00"):
                with self.subTest(target=target.__name__, code=code.hex()):
                    with self.assertRaises(target.ToolError):
                        run(target, code, lambda m, buf: m.regs.__setitem__(0, BASE + 1))
            # Aligned xorps and unaligned movups controls still work.
            m, _ = run(target, b"\x0f\x57\x00",
                       lambda m, buf: (m.regs.__setitem__(0, BASE),
                                       m.xmm.__setitem__(0, (1 << 128) - 1)))
            self.assertNotEqual(m.xmm[0], (1 << 128) - 1)
            m, _ = run(target, b"\x0f\x10\x00",
                       lambda m, buf: m.regs.__setitem__(0, BASE + 1))
            self.assertEqual(m.xmm[0] & 0xFF, 1)

    def test_mandatory_prefix_forms_refused(self):
        refused = (
            b"\x0f\xef\xc8",        # plain pxor is the MMX form
            b"\xf3\x66\x0f\xef\xc8",
            b"\x0f\xd7\xc8",        # plain pmovmskb is the MMX form
            b"\xf3\x0f\x54\xc8",    # andps with F3
            b"\xf2\x0f\x56\xc8",    # orps with F2
            b"\xf2\x0f\x50\xc8",    # movmskps with F2
            b"\x0f\x6f\xc8",        # plain movq mm
            b"\xf2\x0f\x6f\xc8",
            b"\x0f\x7f\xc8",
            b"\x0f\x74\xc8",        # plain pcmpeqb is the MMX form
            b"\xf3\x66\x0f\xdb\xc8",
            b"\x0f\xeb\xc8",        # plain por is the MMX form
            b"\xf3\x66\x0f\x6e\xc8",
            b"\xf3\x66\x0f\x60\xc8",
        )
        for target in MODULES:
            for code in refused:
                with self.subTest(target=target.__name__, code=code.hex()):
                    with self.assertRaises(target.ToolError):
                        run(target, code)
            for code in (b"\x66\x0f\xef\xc8", b"\x66\x0f\xd7\xc8",
                         b"\x66\x0f\x6f\xc8", b"\xf3\x0f\x6f\xc8",
                         b"\x66\x0f\x74\xc8", b"\x66\x0f\xeb\xc8"):
                with self.subTest(target=target.__name__, code=code.hex()):
                    run(target, code)

    def test_movsd_movss_scalar_width(self):
        for target in MODULES:
            # movsd load clears the upper half.
            m, _ = run(target, b"\xf2\x0f\x10\x00",
                       lambda m, buf: (m.regs.__setitem__(0, BASE),
                                       m.xmm.__setitem__(0, (1 << 128) - 1)))
            self.assertEqual(m.xmm[0] >> 64, 0)
            self.assertEqual(m.xmm[0] & 0xFF, 0)
            # movsd / movss stores write only 8 / 4 bytes.
            for code, width in ((b"\xf2\x0f\x11\x00", 8), (b"\xf3\x0f\x11\x00", 4)):
                m, buf = run(target, code,
                             lambda m, buf: (m.regs.__setitem__(0, BASE),
                                             m.xmm.__setitem__(0, (1 << 128) - 1)))
                self.assertEqual(bytes(buf[:width]), b"\xff" * width)
                self.assertEqual(buf[width], width)

    def test_wei_mov_r16_imm16_preserves_upper_bits(self):
        m, _ = run(wei, b"\x66\xb8\x34\x12",
                   lambda m, buf: m.regs.__setitem__(0, 0xDEAD_BEEF_0000_0000))
        self.assertEqual(m.regs[0], 0xDEAD_BEEF_0000_1234)
        m, _ = run(wei, b"\xb8\x78\x56\x34\x12",
                   lambda m, buf: m.regs.__setitem__(0, 0xDEAD_BEEF_0000_0000))
        self.assertEqual(m.regs[0], 0x1234_5678)


if __name__ == "__main__":
    unittest.main()
