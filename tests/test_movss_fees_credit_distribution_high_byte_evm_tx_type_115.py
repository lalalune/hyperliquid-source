import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_tx_type_name_codec_115 as tx  # noqa: E402
import fees_credit_distribution_115 as fees  # noqa: E402


def dec(raw):
    return fees.decode_one(bytes(raw) + b"\x90" * 16, 0, 0x1000)


class FeesScalarSseTests(unittest.TestCase):
    def machine(self):
        m = fees.Machine.__new__(fees.Machine)
        m.img = None
        m.arenas = [fees.Arena(0x7000_0000_0000, 0x1000, strict=False)]
        m.regs = [0] * 16
        m.xmm = [[0, 0] for _ in range(16)]
        m.regs[7] = 0x7000_0000_0000 + 0x40  # rdi
        return m

    def test_movss_decode_width_and_prefix_order(self):
        # F3 0F 10 07 = movss xmm0, [rdi]; F3 0F 11 07 = movss [rdi], xmm0
        for raw in (b"\xf3\x0f\x10\x07", b"\xf3\x0f\x11\x07"):
            ins = dec(raw)
            self.assertEqual((ins.op, ins.width), ("movss", 32))
        # The mandatory prefix closest to the opcode wins.
        self.assertEqual(dec(b"\x66\xf3\x0f\x10\x07").op, "movss")
        self.assertEqual(dec(b"\xf3\x66\x0f\x10\x07").op, "movupd")
        self.assertEqual(dec(b"\x66\xf2\x0f\x10\x07").op, "movsd")
        self.assertEqual(dec(b"\xf2\x66\x0f\x10\x07").op, "movupd")
        # Controls: unprefixed / 66 forms stay 128-bit.
        self.assertEqual((dec(b"\x0f\x10\x07").op, dec(b"\x0f\x10\x07").width),
                         ("movups", 128))
        self.assertEqual((dec(b"\x66\x0f\x28\x07").op, dec(b"\x66\x0f\x28\x07").width),
                         ("movapd", 128))

    def test_f2_f3_on_movaps_forms_rejected(self):
        # F2/F3 0F 28 and 0F 29 have no scalar meaning; they are not
        # 64-bit movaps/movapd.
        for raw in (b"\xf3\x0f\x28\x07", b"\xf2\x0f\x28\x07",
                    b"\xf3\x0f\x29\x07", b"\xf2\x0f\x29\x07"):
            with self.assertRaises(fees.EvidenceError):
                dec(raw)

    def test_movss_load_store_and_register_merge(self):
        m = self.machine()
        addr = m.regs[7]
        m.store(addr, 8, 0xAABBCCDD44332211)
        m.store(addr + 8, 8, 0x1122334455667788)
        m.xmm[0] = [0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF]
        m.do_sse(dec(b"\xf3\x0f\x10\x07"))  # movss xmm0, [rdi]
        self.assertEqual(m.xmm[0], [0x44332211, 0])

        m.xmm[0] = [0xDEADBEEFCAFEBABE, 0x0123456789ABCDEF]
        m.do_sse(dec(b"\xf3\x0f\x11\x07"))  # movss [rdi], xmm0: 4 bytes only
        self.assertEqual(m.load(addr, 8), 0xAABBCCDDCAFEBABE)
        self.assertEqual(m.load(addr + 8, 8), 0x1122334455667788)

        # F3 0F 10 C1 = movss xmm0, xmm1 merges the low dword only.
        m.xmm[0] = [0x1111111122222222, 0x3333333333333333]
        m.xmm[1] = [0x4444444455555555, 0x6666666666666666]
        m.do_sse(dec(b"\xf3\x0f\x10\xc1"))
        self.assertEqual(m.xmm[0], [0x1111111155555555, 0x3333333333333333])

    def test_movsd_register_merge_and_store(self):
        m = self.machine()
        addr = m.regs[7]
        m.store(addr, 8, 0xAABBCCDD44332211)
        m.store(addr + 8, 8, 0x1122334455667788)
        # F2 0F 10 C1 = movsd xmm0, xmm1 merges the low qword only.
        m.xmm[0] = [0x1111111111111111, 0x3333333333333333]
        m.xmm[1] = [0x4444444444444444, 0x6666666666666666]
        m.do_sse(dec(b"\xf2\x0f\x10\xc1"))
        self.assertEqual(m.xmm[0], [0x4444444444444444, 0x3333333333333333])
        # F2 0F 11 07 = movsd [rdi], xmm0: 8 bytes only.
        m.do_sse(dec(b"\xf2\x0f\x11\x07"))
        self.assertEqual(m.load(addr, 8), 0x4444444444444444)
        self.assertEqual(m.load(addr + 8, 8), 0x1122334455667788)


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.code = bytes(code)
        self.cache = {}

    def read(self, va, n):
        off = va - self.base
        chunk = self.code[off:off + n]
        return chunk + b"\x90" * (n - len(chunk))


class TxHighByteRmTests(unittest.TestCase):
    def decode(self, raw):
        return tx.decode(FakeImage(raw), 0x1000)

    def test_high_byte_rm_forms_rejected_without_rex(self):
        # Without a REX byte these r/m fields name AH, not SPL:
        # 88 C4 mov ah, al | 80 C4 01 add ah, 1 | C6 C4 7F mov ah, 0x7f
        # C0 E4 01 shl ah, 1 | 0F B6 C4 movzx eax, ah
        for raw in (b"\x88\xc4", b"\x80\xc4\x01", b"\xc6\xc4\x7f",
                    b"\xc0\xe4\x01", b"\x0f\xb6\xc4"):
            with self.assertRaises(tx.Reject):
                self.decode(raw)

    def test_rex_and_low_byte_controls_still_decode(self):
        # 40 88 C4 = mov spl, al (any REX byte selects the low byte).
        ins = self.decode(b"\x40\x88\xc4")
        self.assertEqual((ins.op, ins.rm), ("mov", ("reg", 4)))
        # 88 C1 = mov cl, al; 0F B6 C1 = movzx eax, cl;
        # 0F B7 C4 = movzx eax, sp (word source, no high-byte alias).
        self.assertEqual(self.decode(b"\x88\xc1").rm, ("reg", 1))
        self.assertEqual(self.decode(b"\x0f\xb6\xc1").op, "movzx8")
        self.assertEqual(self.decode(b"\x0f\xb7\xc4").op, "movzx16")


if __name__ == "__main__":
    unittest.main()
