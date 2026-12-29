import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


class FakeImage:
    def __init__(self, code):
        self.blob = bytes(code) + bytes(64)

    def offset(self, va):
        return va


def machine(code):
    return x86_115.Machine(FakeImage(code))


def recording_hook(seen):
    def hook(m):
        seen.append((m.regs[x86_115.RSP],
                     m.memory.read(m.regs[x86_115.RSP], 8),
                     m.memory.read(m.regs[x86_115.RSP] + 8, 8)))
        m.regs[x86_115.RAX] = 42
    return hook


class CalliStubFrameTests(unittest.TestCase):
    def test_indirect_call_hook_sees_return_frame(self):
        # call *rax; ret, with rax naming a stub slot. The hook must
        # see the ABI frame a direct call gives it: rsp decremented,
        # [rsp] the return address, [rsp+8] the caller's stack top
        # (here the run sentinel).
        seen = []
        m = machine([0xFF, 0xD0, 0xC3])
        m.slots[0x1234] = recording_hook(seen)
        self.assertEqual(m.run(0, {x86_115.RAX: 0x1234}), 42)
        entry_rsp = x86_115.STACK_TOP - 0x100 - 8
        self.assertEqual(seen, [(entry_rsp - 8, 2,
                                 x86_115.RETURN_SENTINEL)])

    def test_direct_call_hook_frame_unchanged(self):
        # call 0x100; ret -- the direct-call frame is the control.
        seen = []
        m = machine([0xE8, 0xFB, 0x00, 0x00, 0x00, 0xC3])
        m.calls[0x100] = recording_hook(seen)
        self.assertEqual(m.run(0, {}), 42)
        entry_rsp = x86_115.STACK_TOP - 0x100 - 8
        self.assertEqual(seen, [(entry_rsp - 8, 5,
                                 x86_115.RETURN_SENTINEL)])

    def test_tail_jump_hook_frame_unchanged(self):
        # jmp *rax -- a tail jump reuses the caller's frame, so the
        # hook sees the run sentinel at [rsp] with rsp undecremented.
        seen = []
        m = machine([0xFF, 0xE0])
        m.slots[0x1234] = recording_hook(seen)
        self.assertEqual(m.run(0, {x86_115.RAX: 0x1234}), 42)
        entry_rsp = x86_115.STACK_TOP - 0x100 - 8
        self.assertEqual(seen, [(entry_rsp, x86_115.RETURN_SENTINEL,
                                 m.memory.read(entry_rsp + 8, 8))])


if __name__ == "__main__":
    unittest.main()
