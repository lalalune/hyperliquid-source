"""Regression: SHLD/SHRD count is masked to 5 bits even at 64-bit width.

Intel SDM SHLD/SHRD: the count is masked to 5 bits (0..31) regardless of
operand size, unlike SHL/SHR which mask to 6 bits in 64-bit mode.  A count
of 32 is therefore a no-op that preserves the destination and the flags,
and a count of 33 shifts by 1.
"""
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_blake2f_compress115 as t  # noqa: E402

RAX, RCX, RDX = 0x8000000000000000, 0x1122334455667788, 0x2233445566778899


def run(code, regs):
    ins = t.decode(lambda va, n: (code + b"\x90" * 32)[:n], 0)
    mach = t.Machine.__new__(t.Machine)
    mach.regs = list(regs)
    mach.xmm = [0] * 16
    mem = bytearray(0x10000)
    mach.memory = types.SimpleNamespace(
        read=lambda a, w: int.from_bytes(mem[a & 0xFFFF:(a & 0xFFFF) + w].ljust(w, b"\0"), "little"),
        write=lambda a, w, v: mem.__setitem__(slice(a & 0xFFFF, (a & 0xFFFF) + w),
                                              (v & ((1 << (8 * w)) - 1)).to_bytes(w, "little")),
    )
    mach.intercepts = {}
    mach.unsupported_flags = set()
    for flag in ("cf", "zf", "sf", "of", "pf", "af", "df"):
        setattr(mach, flag, True)
    mach.step(ins)
    return mach


def base_regs():
    return [RAX, RCX, RDX, 0x2000, 0x8000, 0x7F00, 0x3000, 0x4000] + [0] * 8


class ShldShrdCountMask(unittest.TestCase):
    def test_shld_imm32_is_noop(self):
        mach = run(bytes.fromhex("480fa4c120"), base_regs())  # shld rcx, rax, 32
        self.assertEqual(mach.regs[1], RCX)
        self.assertTrue(mach.cf and mach.zf and mach.sf and mach.of and mach.pf)

    def test_shrd_imm33_shifts_by_one(self):
        mach = run(bytes.fromhex("480facc121"), base_regs())  # shrd rcx, rax, 33
        self.assertEqual(mach.regs[1], (RCX >> 1) | ((RAX & 1) << 63))
        self.assertFalse(mach.cf)  # last bit out is old rcx bit 0
        self.assertFalse(mach.sf)  # fill bit is rax bit 0 = 0
        self.assertFalse(mach.zf)

    def test_shld_cl32_is_noop(self):
        regs = base_regs()
        regs[1] = 32
        mach = run(bytes.fromhex("480fa5c2"), regs)  # shld rdx, rax, cl
        self.assertEqual(mach.regs[2], RDX)
        self.assertTrue(mach.cf and mach.zf and mach.sf and mach.of and mach.pf)


if __name__ == "__main__":
    unittest.main()
