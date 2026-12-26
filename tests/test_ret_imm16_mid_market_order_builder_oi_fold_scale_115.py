import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import mid_market_order_builder_115 as mid  # noqa: E402
import oi_fold_scale_115 as oi  # noqa: E402

VA = 0x1000
MODULES = (mid, oi)


class Memory:
    def __init__(self):
        self.data = {}

    def read(self, va, n):
        return int.from_bytes(
            bytes(self.data.get(va + i, 0) for i in range(n)), "little")

    def write(self, va, n, val):
        for i in range(n):
            self.data[va + i] = (val >> (8 * i)) & 0xFF


def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)


def run(mod, code, rsp=0x8000, stack=(0xDEAD, 0x1111, 0x2222)):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[mod.RSP] = rsp
    emu.memory = Memory()
    for index, value in enumerate(stack):
        emu.memory.write(rsp + 8 * index, 8, value)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = True
    return emu, row, emu.step(row)


class RetImm16Tests(unittest.TestCase):
    def test_decode_ret_imm16_and_sibling(self):
        for mod in MODULES:
            row = decode(mod, bytes.fromhex("c21000"))
            self.assertEqual((row.op, row.target, row.size),
                             ("ret", 0x10, 3))
            # imm16 is unsigned: 0xFFFF releases 65535 bytes, not -1.
            row = decode(mod, bytes.fromhex("c2ffff"))
            self.assertEqual((row.op, row.target, row.size),
                             ("ret", 0xFFFF, 3))
            self.assertEqual(decode(mod, bytes.fromhex("c3")).op, "ret")
            self.assertIsNone(decode(mod, bytes.fromhex("c3")).target)

    def test_ret_imm16_pops_target_and_releases_arguments(self):
        for mod in MODULES:
            emu, _, pc = run(mod, bytes.fromhex("c21000"))
            self.assertEqual(pc, 0xDEAD)
            # 8 bytes for the return address plus 0x10 of arguments.
            self.assertEqual(emu.regs[mod.RSP], 0x8000 + 8 + 0x10)
            self.assertTrue(emu.cf and emu.zf and emu.sf
                            and emu.of and emu.pf)

    def test_ret_imm16_zero_and_plain_ret_keep_stack(self):
        for mod in MODULES:
            emu, _, pc = run(mod, bytes.fromhex("c20000"))
            self.assertEqual((pc, emu.regs[mod.RSP]), (0xDEAD, 0x8008))
            emu, _, pc = run(mod, bytes.fromhex("c3"))
            self.assertEqual((pc, emu.regs[mod.RSP]), (0xDEAD, 0x8008))


if __name__ == "__main__":
    unittest.main()
