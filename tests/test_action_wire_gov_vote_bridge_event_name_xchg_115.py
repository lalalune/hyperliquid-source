#!/usr/bin/env python3
"""XCHG (86h/87h and 90h-97h) in the #115 interpreters.

Neither action_wire_gov_vote_codec_115 nor bridge_event_name_codec_115
decoded any XCHG encoding -- not even 90h, the xchg rAX, rAX NOP --
although both model the register/memory operand forms XCHG needs.
XCHG swaps its operands at operand size (86h byte, 87h/90h-97h by
66h/REX.W), so a 32-bit swap zero-extends both destinations while
8/16-bit swaps preserve the upper bits, and it leaves every flag
unchanged.  Without REX, 86h reg/rm 4-7 is AH/CH/DH/BH, which this
subset refuses on either side, like its 88h form.
"""
import importlib.util
import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    _stub = types.ModuleType(_name)
    _stub.sections = lambda blob: []
    _stub.eh_frame_records = lambda blob: []
    sys.modules.setdefault(_name, _stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = (load("action_wire_gov_vote_codec_115"),
           load("bridge_event_name_codec_115"))
CODE = 0x1000
SCRATCH = 0x1000_0000
RAX, RCX, R9 = 0, 1, 9


class FakeImage:
    def __init__(self, code):
        self.code = bytes(code)
        self.cache = {}

    def read(self, va, n):
        off = va - CODE
        if off < 0 or off >= len(self.code):
            raise AssertionError("unexpected read at 0x%x" % va)
        chunk = self.code[off:off + n]
        return chunk + b"\x90" * (n - len(chunk))


def run(module, code, regs=None, mem=None, flags=False):
    img = FakeImage(code + b"\xc3")
    machine = module.Machine(img, {})
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for addr, raw in (mem or {}).items():
        for i, byte in enumerate(raw):
            machine.mem[addr + i] = byte
    if flags:
        machine.zf = machine.cf = machine.sf = machine.of = True
    machine.run(CODE)
    return machine


class XchgTests(unittest.TestCase):
    def both(self, code, **kw):
        return [run(module, code, **kw) for module in MODULES]

    def test_87_reg_reg_widths(self):
        regs = {RAX: 0x1122334455667788, RCX: 0xAABBCCDD11223344}
        for m in self.both(b"\x87\xc1", regs=regs):  # xchg ecx, eax
            self.assertEqual((m.regs[RAX], m.regs[RCX]),
                             (0x11223344, 0x55667788))  # both zero-extended
        for m in self.both(b"\x48\x87\xc1", regs=regs):  # xchg rcx, rax
            self.assertEqual((m.regs[RAX], m.regs[RCX]),
                             (0xAABBCCDD11223344, 0x1122334455667788))
        for m in self.both(b"\x66\x87\xc1", regs=regs):  # xchg cx, ax
            self.assertEqual((m.regs[RAX], m.regs[RCX]),
                             (0x1122334455663344, 0xAABBCCDD11227788))

    def test_86_byte_and_rex_low_byte(self):
        regs = {RAX: 0x1122334455667788, RCX: 0xAABBCCDD11223344}
        for m in self.both(b"\x86\xc1", regs=regs):  # xchg cl, al
            self.assertEqual((m.regs[RAX], m.regs[RCX]),
                             (0x1122334455667744, 0xAABBCCDD11223388))
        # 41 86 c1 = xchg r9b, al (REX.B makes rm a low-byte register)
        regs[R9] = 0x0102030405060708
        for m in self.both(b"\x41\x86\xc1", regs=regs):
            self.assertEqual(m.regs[RAX], 0x1122334455667708)
            self.assertEqual(m.regs[R9], 0x0102030405060788)

    def test_86_high_byte_rejected_without_rex(self):
        for code in (b"\x86\xe1", b"\x86\xc4"):  # xchg cl, ah / xchg ah, al
            for module in MODULES:
                with self.assertRaises(module.Reject):
                    run(module, code)

    def test_xchg_memory_and_rip_relative(self):
        regs = {RAX: 0x1122334455667788, RCX: SCRATCH}
        mem = {SCRATCH: struct.pack("<I", 0xDEADBEEF)}
        for m in self.both(b"\x87\x01", regs=regs, mem=mem):  # xchg [rcx], eax
            self.assertEqual(m.regs[RAX], 0xDEADBEEF)
            self.assertEqual(bytes(m.mem[SCRATCH + i] for i in range(4)),
                             struct.pack("<I", 0x55667788))
        for m in self.both(b"\x86\x01", regs=regs, mem=mem):  # xchg [rcx], al
            self.assertEqual(m.regs[RAX], 0x11223344556677EF)
            self.assertEqual(m.mem[SCRATCH], 0x88)
        disp = SCRATCH - (CODE + 6)
        code = b"\x87\x05" + struct.pack("<i", disp)  # xchg [rip+disp], eax
        for m in self.both(code, regs={RAX: 0x1122334455667788}, mem=mem):
            self.assertEqual(m.regs[RAX], 0xDEADBEEF)
            self.assertEqual(bytes(m.mem[SCRATCH + i] for i in range(4)),
                             struct.pack("<I", 0x55667788))

    def test_90_to_97_xchg_rax(self):
        regs = {RAX: 0x1122334455667788, RCX: 0xAABBCCDD11223344}
        # 90h is xchg eax, eax: the 32-bit form zero-extends RAX;
        # 66 90 (ax) and 48 90 (rax) leave the full register intact.
        for m in self.both(b"\x90", regs=regs):
            self.assertEqual((m.regs[RAX], m.regs[RCX]), (0x55667788, regs[RCX]))
        for code in (b"\x66\x90", b"\x48\x90"):
            for m in self.both(code, regs=regs):
                self.assertEqual((m.regs[RAX], m.regs[RCX]),
                                 (regs[RAX], regs[RCX]))
        for m in self.both(b"\x91", regs=regs):  # xchg ecx, eax
            self.assertEqual((m.regs[RAX], m.regs[RCX]),
                             (0x11223344, 0x55667788))
        for m in self.both(b"\x48\x91", regs=regs):  # xchg rcx, rax
            self.assertEqual((m.regs[RAX], m.regs[RCX]),
                             (0xAABBCCDD11223344, 0x1122334455667788))
        for m in self.both(b"\x66\x91", regs=regs):  # xchg cx, ax
            self.assertEqual((m.regs[RAX], m.regs[RCX]),
                             (0x1122334455663344, 0xAABBCCDD11227788))
        regs[R9] = 0x0102030405060708
        for m in self.both(b"\x49\x91", regs=regs):  # xchg r9, rax
            self.assertEqual((m.regs[RAX], m.regs[R9]),
                             (0x0102030405060708, 0x1122334455667788))

    def test_flags_unchanged_and_mov_control(self):
        regs = {RAX: 0x1122334455667788, RCX: SCRATCH}
        mem = {SCRATCH: struct.pack("<Q", 0xDEADBEEFCAFEBABE)}
        for code in (b"\x87\xc1", b"\x48\x87\x01", b"\x91", b"\x90"):
            for m in self.both(code, regs=regs, mem=mem, flags=True):
                self.assertTrue(m.zf and m.cf and m.sf and m.of)
        for m in self.both(b"\x89\xc1", regs={RAX: 0x1122334455667788}):
            self.assertEqual(m.regs[RCX], 0x55667788)  # mov ecx, eax


if __name__ == "__main__":
    unittest.main()
