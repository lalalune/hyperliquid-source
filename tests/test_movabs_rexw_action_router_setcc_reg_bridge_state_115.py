import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_router_115 as router  # noqa: E402
import bridge_state_serializer_115 as bridge  # noqa: E402

BASE = 0x1000


class FakeImage:
    def __init__(self, code):
        self.code = bytes(code) + b"\x90" * 16
        self.cache = {}
        self.icache = {}

    def byte(self, va):
        return self.code[va - BASE]

    def read(self, va, n):
        return self.code[va - BASE:va - BASE + n]


def step_router(code, regs=None):
    emu = router.Emu.__new__(router.Emu)
    emu.img = FakeImage(code)
    emu.mem = {}
    emu.r = [0] * 16
    emu.cf = emu.zf = False
    emu.trace = []
    emu.visited = set()
    emu.rip = BASE
    for index, value in (regs or {}).items():
        emu.r[index] = value
    emu.step()
    return emu


class MovabsAndMovsxdWidthTests(unittest.TestCase):
    def test_movabs_rexw_reads_imm64(self):
        # 48 b8 <imm64> = movabs rax, imm64 (10 bytes, not 5)
        emu = step_router(b"\x48\xb8\x88\x77\x66\x55\x44\x33\x22\x11")
        self.assertEqual(emu.r[0], 0x1122334455667788)
        self.assertEqual(emu.rip, BASE + 10)
        # 49 b9 <imm64> = movabs r9, imm64
        emu = step_router(b"\x49\xb9\x01\x02\x03\x04\x05\x06\x07\x08")
        self.assertEqual(emu.r[9], 0x0807060504030201)
        self.assertEqual(emu.rip, BASE + 10)

    def test_mov_imm32_without_rexw_still_zero_extends(self):
        emu = step_router(b"\xb8\x78\x56\x34\x12", {0: 0xFFFFFFFFFFFFFFFF})
        self.assertEqual(emu.r[0], 0x12345678)
        self.assertEqual(emu.rip, BASE + 5)

    def test_movsxd_without_rexw_zero_extends(self):
        # 63 c1 = movsxd eax, ecx: a 32-bit write, bits 32..63 cleared
        emu = step_router(b"\x63\xc1", {0: 0xFFFFFFFFFFFFFFFF, 1: 0xDEADBEEF80000000})
        self.assertEqual(emu.r[0], 0x80000000)
        # 48 63 c1 = movsxd rax, ecx: sign-extends the 32-bit source
        emu = step_router(b"\x48\x63\xc1", {1: 0xDEADBEEF80000000})
        self.assertEqual(emu.r[0], 0xFFFFFFFF80000000)


class SetccRegFieldTests(unittest.TestCase):
    def decode(self, code):
        return bridge.extra_decode(FakeImage(code), BASE)

    def test_setcc_reg_zero_decodes(self):
        ins = self.decode(b"\x0f\x95\xc0")  # setne al
        self.assertEqual((ins.op, ins.size, ins.length), ("setne", 1, 3))
        ins = self.decode(b"\x41\x0f\x92\xc0")  # setb r8b (REX.B extends rm)
        self.assertEqual((ins.op, ins.rm), ("setb", ("reg", 8)))

    def test_setcc_ignores_the_reg_field(self):
        # The processor does not read ModRM.reg here: 0f 95 c8 is setne al too.
        for code in (b"\x0f\x95\xc8", b"\x0f\x92\xd0", b"\x0f\x96\xf8", b"\x0f\x97\xe8"):
            ins = self.decode(code)
            self.assertEqual((ins.size, ins.length, ins.rm), (1, 3, ("reg", 0)))


if __name__ == "__main__":
    unittest.main()
