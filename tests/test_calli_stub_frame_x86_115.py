import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402

BASE = 0x1000
SLOT = 0x7700000000
# mov rax, SLOT; call rax; ret   (return address BASE+12)
CALLI = BASE
# call +0; ret                    (target BASE+5, return address BASE+5)
CALL = BASE + 0x20
# mov rax, SLOT; jmp rax          (tail jump: hook returns to caller)
JMPI = BASE + 0x40
ENTRY_RSP = x86_115.STACK_TOP - 0x100 - 8  # run() pushes the sentinel


class FakeImage:
    def __init__(self):
        blob = bytearray(0x90 for _ in range(0x100))
        blob[0x00:0x0D] = b"\x48\xb8" + struct.pack("<Q", SLOT) + b"\xff\xd0\xc3"
        blob[0x20:0x26] = b"\xe8\x00\x00\x00\x00\xc3"
        blob[0x40:0x4C] = b"\x48\xb8" + struct.pack("<Q", SLOT) + b"\xff\xe0"
        self.blob = bytes(blob)

    def offset(self, va):
        return va - BASE


def machine(seen):
    mach = x86_115.Machine(FakeImage())

    def hook(m):
        seen.append((m.regs[x86_115.RSP],
                     m.memory.read(m.regs[x86_115.RSP], 8),
                     m.memory.read(m.regs[x86_115.RSP] + 8, 8)))
        m.regs[x86_115.RAX] = 42

    mach.slots[SLOT] = hook
    mach.calls[CALL + 5] = hook
    return mach


class CalliStubFrameTests(unittest.TestCase):
    """A direct call to a stub pushes the return address before the
    hook runs, so the hook sees the ABI frame: [rsp] is the return
    address and stack arguments start at [rsp+8]. An indirect call
    through a slot ran the hook with no frame pushed, so the same
    hook read the caller's stack top as the return address and every
    stack argument one slot low."""

    def test_direct_call_stub_frame(self):
        seen = []
        self.assertEqual(machine(seen).run(CALL, {}), 42)
        self.assertEqual(seen, [(ENTRY_RSP - 8, CALL + 5,
                                 x86_115.RETURN_SENTINEL)])

    def test_indirect_call_stub_frame(self):
        seen = []
        self.assertEqual(machine(seen).run(CALLI, {}), 42)
        self.assertEqual(seen, [(ENTRY_RSP - 8, CALLI + 12,
                                 x86_115.RETURN_SENTINEL)])

    def test_indirect_tail_jump_stub_frame(self):
        seen = []
        self.assertEqual(machine(seen).run(JMPI, {}), 42)
        self.assertEqual(seen, [(ENTRY_RSP, x86_115.RETURN_SENTINEL,
                                 0)])


if __name__ == "__main__":
    unittest.main()
