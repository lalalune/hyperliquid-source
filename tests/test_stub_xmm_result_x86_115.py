import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402

BASE = 0x1000
SLOT = 0x7700000000
BITS = 0x400921FB54442D18  # pi as f64 bits
CALLI = BASE          # mov rax, SLOT; call rax; ret
CALL = BASE + 0x20    # call +0; ret
JMPI = BASE + 0x40    # mov rax, SLOT; jmp rax


class FakeImage:
    def __init__(self):
        blob = bytearray(0x90 for _ in range(0x100))
        blob[0x00:0x0D] = b"\x48\xb8" + struct.pack("<Q", SLOT) + b"\xff\xd0\xc3"
        blob[0x20:0x26] = b"\xe8\x00\x00\x00\x00\xc3"
        blob[0x40:0x4C] = b"\x48\xb8" + struct.pack("<Q", SLOT) + b"\xff\xe0"
        self.blob = bytes(blob)

    def offset(self, va):
        return va - BASE


def machine(set_result=True):
    mach = x86_115.Machine(FakeImage())

    def hook(m):
        if set_result:
            m.xmm_result = BITS
        m.regs[x86_115.RAX] = 42

    mach.slots[SLOT] = hook
    mach.calls[CALL + 5] = hook
    return mach


class StubXmmResultTests(unittest.TestCase):
    """stub() poisons every XMM register after the hook runs, so a
    hook returning a float can only hand it back through
    xmm_result. Only the indirect-call path applied that result;
    a direct call or a tail jump through a slot silently dropped
    it and left xmm0 poisoned."""

    def test_direct_call_hook_float_result(self):
        mach = machine()
        self.assertEqual(mach.run(CALL, {}), 42)
        self.assertEqual(mach.xmm[0], BITS)

    def test_indirect_call_hook_float_result(self):
        mach = machine()
        self.assertEqual(mach.run(CALLI, {}), 42)
        self.assertEqual(mach.xmm[0], BITS)

    def test_tail_jump_hook_float_result(self):
        mach = machine()
        self.assertEqual(mach.run(JMPI, {}), 42)
        self.assertEqual(mach.xmm[0], BITS)

    def test_no_result_stays_poisoned_and_stale_result_ignored(self):
        mach = machine(set_result=False)
        mach.xmm_result = BITS  # stale from an earlier hook
        self.assertEqual(mach.run(CALL, {}), 42)
        self.assertEqual(mach.xmm[0],
                         x86_115.POISON | x86_115.POISON << 64)


if __name__ == "__main__":
    unittest.main()
