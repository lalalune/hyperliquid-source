import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_fmt_template_115 as fmt  # noqa: E402
import transport_lz4_stream_api_115 as lz4  # noqa: E402

VA = 0x1000


class FakeImage:
    def __init__(self, code):
        self.code = code + b"\x90" * 16
        self.patches = {}
        self.cache = {}
        self.plt = {}

    def byte(self, va):
        return self.code[va - VA]

    def window(self, va, n):
        return self.code[va - VA:va - VA + n]


def lz4_step(code, regs=None, cf=0):
    img = FakeImage(code)
    ins = lz4.decode_uncached(img, VA)
    m = lz4.Machine(img, VA, VA + 0x100)
    m.flags["cf"] = cf
    for r, v in (regs or {}).items():
        m.regs[r] = v
    m.step(ins)
    return m, ins


def fmt_decode(code):
    return fmt.Decoder(code + b"\x90" * 16, VA).decode(0)


def fmt_machine(regs=None):
    m = fmt.Machine.__new__(fmt.Machine)
    m.regs = [0] * 16
    m.known = [fmt.MASK] * 16
    m.xmm = [None] * 16
    m.cf = m.zf = m.sf = m.of = False
    m.pc = VA
    for r, v in (regs or {}).items():
        m.regs[r] = v
    return m


class Lz4FormsTests(unittest.TestCase):
    def test_imm16_group_and_mov(self):
        _, ins = lz4_step(b"\x66\x81\xc0\x34\x12", {0: 1})  # add ax, 0x1234
        self.assertEqual(ins.size, 5)
        m, ins = lz4_step(b"\x66\xc7\xc0\x34\x12", {0: 0xAAAA0000})
        self.assertEqual(ins.size, 5)
        self.assertEqual(m.regs[0], 0xAAAA1234)
        m, ins = lz4_step(b"\x66\x69\xc3\x34\x12", {3: 2})  # imul ax, bx, 0x1234
        self.assertEqual(ins.size, 5)
        self.assertEqual(m.regs[0] & 0xFFFF, 0x2468)

    def test_accumulator_and_byte_forms(self):
        m, ins = lz4_step(b"\x2d\x05\x00\x00\x00", {0: 0x10})  # sub eax, 5
        self.assertEqual((ins.op, m.regs[0]), ("sub", 0x0B))
        m, _ = lz4_step(b"\x04\x05", {0: 0x100})  # add al, 5
        self.assertEqual(m.regs[0], 0x105)
        m, ins = lz4_step(b"\xa9\x00\xf0\x00\x00", {0: 0x0F00})  # test eax, 0xf000
        self.assertEqual(ins.size, 5)
        self.assertEqual(m.flags["zf"], 1)
        m, _ = lz4_step(b"\x8a\xc3", {0: 0x100, 3: 0x7F})  # mov al, bl
        self.assertEqual(m.regs[0], 0x17F)
        m, _ = lz4_step(b"\x86\xd8", {0: 0x11, 3: 0x22})  # xchg al, bl
        self.assertEqual((m.regs[0], m.regs[3]), (0x22, 0x11))
        with self.assertRaises(lz4.Fault):
            lz4_step(b"\x88\xe0")  # mov al, ah

    def test_adc_sbb_carry(self):
        m, _ = lz4_step(b"\x83\xd0\x05", {0: 0x10}, cf=1)  # adc eax, 5
        self.assertEqual(m.regs[0], 0x16)
        m, _ = lz4_step(b"\x83\xd8\x05", {0: 0x10}, cf=1)  # sbb eax, 5
        self.assertEqual(m.regs[0], 0x0A)
        m, _ = lz4_step(b"\x11\xd8", {0: 0x10, 3: 5}, cf=1)  # adc eax, ebx
        self.assertEqual(m.regs[0], 0x16)

    def test_movsx_setcc_cbw_cdq(self):
        m, _ = lz4_step(b"\x0f\xbe\xc3", {3: 0x80})
        self.assertEqual(m.regs[0], 0xFFFFFF80)
        m, _ = lz4_step(b"\x48\x0f\xbf\xc3", {3: 0x8001})
        self.assertEqual(m.regs[0], 0xFFFFFFFFFFFF8001)
        m, _ = lz4_step(b"\x0f\x94\xc3", {3: 0x100})  # sete bl, zf=0
        self.assertEqual(m.regs[3], 0x100)
        m, _ = lz4_step(b"\x66\x98", {0: 0xAAAA000000001280})  # cbw
        self.assertEqual(m.regs[0], 0xAAAA00000000FF80)
        m, _ = lz4_step(b"\x99", {0: 0x80000001, 2: 0xAAAA5555})  # cdq
        self.assertEqual(m.regs[2], 0xFFFFFFFF)

    def test_group3_group5_shifts(self):
        m, _ = lz4_step(b"\xf7\xfb", {0: (-100) & 0xFFFFFFFF, 2: 0xFFFFFFFF, 3: 7})
        self.assertEqual(m.regs[0], (-14) & 0xFFFFFFFF)
        self.assertEqual(m.regs[2], (-2) & 0xFFFFFFFF)
        m, _ = lz4_step(b"\xf6\xd8", {0: 0x0F})  # neg al
        self.assertEqual(m.regs[0], 0xF1)
        m, _ = lz4_step(b"\xfe\xc0", {0: 0x1FF}, cf=1)  # inc al, CF kept
        self.assertEqual(m.regs[0], 0x100)
        self.assertEqual(m.flags["cf"], 1)
        m, _ = lz4_step(b"\xd2\xe0", {0: 0xFF, 1: 32})  # shl al, cl=32: the count is masked to 0
        self.assertEqual(m.regs[0] & 0xFF, 0xFF)
        m, ins = lz4_step(b"\x63\xc3", {3: 0x80000001})  # movsxd eax, ebx
        self.assertEqual(ins.bits, 32)
        self.assertEqual(m.regs[0], 0x80000001)


class FmtFormsTests(unittest.TestCase):
    def test_group_imm_or_adc_sbb(self):
        for code, mn in ((b"\x83\xc8\x05", "or"), (b"\x83\xd0\x05", "adc"),
                         (b"\x83\xd8\x05", "sbb"), (b"\x80\xc8\x05", "or")):
            self.assertEqual(fmt_decode(code)[1], mn, code.hex())

    def test_accumulator_imm(self):
        va, mn, ops, nxt = fmt_decode(b"\x2d\x05\x00\x00\x00")  # sub eax, 5
        self.assertEqual((mn, nxt - va), ("sub", 5))
        va, mn, ops, nxt = fmt_decode(b"\xa9\x00\xf0\x00\x00")  # test eax, imm32
        self.assertEqual((mn, nxt - va), ("test", 5))
        va, mn, ops, nxt = fmt_decode(b"\x04\x05")  # add al, 5
        self.assertEqual((mn, nxt - va), ("add", 2))

    def test_movsx_setcc_xchg_fe(self):
        self.assertEqual(fmt_decode(b"\x0f\xbe\xc3")[1], "movsx")
        self.assertEqual(fmt_decode(b"\x0f\x9c\xc3")[1], "setl")
        self.assertEqual(fmt_decode(b"\x86\xd8")[1], "xchg")
        self.assertEqual(fmt_decode(b"\xfe\xc0")[1], "inc")
        with self.assertRaises(Exception):
            fmt_decode(b"\x0f\xbe\xc4")  # movsx eax, ah
        m = fmt_machine({3: 0x80})
        m.i_movsx([("r", 0, 4), ("r", 3, 1)])
        self.assertEqual(m.regs[0], 0xFFFFFF80)
        m.sf, m.of, m.zf = True, False, False
        m.i_setl([("r", 3, 1)])
        self.assertEqual(m.regs[3] & 0xFF, 1)

    def test_shifts_and_group3(self):
        self.assertEqual(fmt_decode(b"\xd2\xf8")[1], "sar")  # sar al, cl
        self.assertEqual(fmt_decode(b"\xc0\xe0\x20")[1], "shl")
        va, mn, ops, nxt = fmt_decode(b"\xf7\xfb")  # idiv ebx, no imm follows
        self.assertEqual((mn, nxt - va), ("idiv", 2))
        va, mn, ops, nxt = fmt_decode(b"\xf6\xd8")  # neg al
        self.assertEqual((mn, nxt - va), ("neg", 2))
        m = fmt_machine({0: 0xFF})
        m.i_shl([("r", 0, 1), ("i", 32)])  # the count is masked to 0
        self.assertEqual(m.regs[0] & 0xFF, 0xFF)
        m = fmt_machine({0: (-100) & 0xFFFFFFFF, 2: 0xFFFFFFFF, 3: 7})
        m.i_idiv([("r", 3, 4)])
        self.assertEqual(m.regs[0], (-14) & 0xFFFFFFFF)
        self.assertEqual(m.regs[2], (-2) & 0xFFFFFFFF)

    def test_cbw_cwd(self):
        self.assertEqual(fmt_decode(b"\x66\x98")[1], "cbw")
        m = fmt_machine({0: 0xAAAA000000001280})
        m.i_cbw([("r", 0, 2)])
        self.assertEqual(m.regs[0], 0xAAAA00000000FF80)
        m = fmt_machine({0: 0x80000001, 2: 0xAAAA5555})
        m.i_cwd([("r", 0, 4)])
        self.assertEqual(m.regs[2], 0xFFFFFFFF)


if __name__ == "__main__":
    unittest.main()
