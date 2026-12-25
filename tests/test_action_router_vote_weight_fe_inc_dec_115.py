#!/usr/bin/env python3
"""FE group-4 INC/DEC r/m8 in the #115 interpreters.

Neither action_router_115 nor action_wire_vote_weight_writer_115 decoded
FE /0,/1 (inc/dec byte), although both model the r/m8 operand forms and
the flags INC/DEC sets.  INC/DEC r/m8 wraps modulo 256, preserves the
upper bits of a register destination, sets OF only on 7fh->80h (inc) /
80h->7fh (dec), sets ZF/SF/PF from the byte result, and -- unlike
ADD/SUB -- preserves CF.  FE /2+ are not encodings, and without REX
rm 4-7 is AH/CH/DH/BH, which these subsets refuse like their 84h/88h
forms; with any REX those encodings are low-byte registers.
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


ROUTER = load("action_router_115")
VOTE = load("action_wire_vote_weight_writer_115")
CODE = 0x1000
SCRATCH = 0x1000_0000
RAX, RCX, R9 = 0, 1, 9


class FakeImage:
    def __init__(self, code):
        self.code = bytes(code)
        self.cache = {}

    def byte(self, va):
        off = va - CODE
        if off < 0 or off >= len(self.code):
            raise AssertionError("unexpected read at 0x%x" % va)
        return self.code[off]

    def read(self, va, n):
        chunk = bytes(self.byte(va + i) for i in range(n) if va + i - CODE < len(self.code))
        return chunk + b"\x90" * (n - len(chunk))


def run_vote(code, regs=None, mem=None, cf=False):
    machine = VOTE.Machine(FakeImage(code + b"\xc3"), {})
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for addr, raw in (mem or {}).items():
        for i, byte in enumerate(raw):
            machine.mem[addr + i] = byte
    machine.cf = cf
    machine.run(CODE)
    return machine


def run_router(code, regs=None, mem=None, cf=False):
    machine = ROUTER.Emu(FakeImage(code + b"\xc3"), 0, False, [],
                         (SCRATCH, SCRATCH, SCRATCH, SCRATCH))
    for reg, value in (regs or {}).items():
        machine.r[reg] = value
    for addr, raw in (mem or {}).items():
        for i, byte in enumerate(raw):
            machine.mem[addr + i] = byte
    machine.cf = cf
    machine.r[4] = SCRATCH + 0x1000
    machine.w64(machine.r[4], machine.ret_sentinel)
    machine.rip = CODE
    for _ in range(10):
        if machine.rip == machine.ret_sentinel:
            return machine
        machine.step()
    raise AssertionError("step limit")


class FeIncDecTests(unittest.TestCase):
    def both(self, code, **kw):
        return run_vote(code, **kw), run_router(code, **kw)

    @staticmethod
    def rax(machine):
        return machine.regs[RAX] if hasattr(machine, "regs") else machine.r[RAX]

    def test_inc_dec_reg_upper_bits_and_cf_preserved(self):
        regs = {RAX: 0x1122334455667788, RCX: 0xAABBCCDD11223344}
        for m in self.both(b"\xfe\xc0", regs=regs, cf=True):  # inc al
            self.assertEqual(self.rax(m), 0x1122334455667789)
            self.assertTrue(m.cf and not m.zf and not m.pf)  # 0x89: odd parity
        for m in self.both(b"\xfe\xc9", regs=regs, cf=False):  # dec cl
            rcx = m.regs[RCX] if hasattr(m, "regs") else m.r[RCX]
            self.assertEqual(rcx, 0xAABBCCDD11223343)
            self.assertFalse(m.cf or m.zf or m.pf)  # 0x43: odd parity

    def test_wrap_and_overflow_boundaries(self):
        # inc al: ff->00 sets ZF/PF, not OF; CF survives the wrap.
        vote, router = self.both(b"\xfe\xc0", regs={RAX: 0xFF}, cf=True)
        for m in (vote, router):
            self.assertEqual(self.rax(m), 0)
            self.assertTrue(m.cf and m.zf and m.pf)
        self.assertFalse(vote.of or vote.sf)
        # inc al: 7f->80 sets OF/SF, PF clear (0x80 odd parity).
        vote, router = self.both(b"\xfe\xc0", regs={RAX: 0x7F})
        for m in (vote, router):
            self.assertEqual(self.rax(m), 0x80)
            self.assertFalse(m.zf or m.pf)
        self.assertTrue(vote.of and vote.sf)
        # dec al: 80->7f sets OF, clears SF; 00->ff sets SF/PF, not OF.
        vote, _ = self.both(b"\xfe\xc8", regs={RAX: 0x80})
        self.assertEqual(self.rax(vote), 0x7F)
        self.assertTrue(vote.of and not vote.sf)
        vote, router = self.both(b"\xfe\xc8", regs={RAX: 0}, cf=True)
        for m in (vote, router):
            self.assertEqual(self.rax(m), 0xFF)
            self.assertTrue(m.cf and m.pf and not m.zf)
        self.assertTrue(vote.sf and not vote.of)

    def test_memory_disp8_and_rip_relative(self):
        mem = {SCRATCH: b"\x7f\x80"}
        for m in self.both(b"\xfe\x01\xfe\x49\x01", regs={RCX: SCRATCH},
                           mem=mem):  # inc byte [rcx]; dec byte [rcx+1]
            self.assertEqual((m.mem[SCRATCH], m.mem[SCRATCH + 1]), (0x80, 0x7F))
        disp = SCRATCH - (CODE + 6)
        code = b"\xfe\x05" + struct.pack("<i", disp)  # inc byte [rip+disp]
        for m in self.both(code, mem={SCRATCH: b"\xff"}):
            self.assertEqual(m.mem[SCRATCH], 0)
            self.assertTrue(m.zf)

    def test_rex_forms_and_rejections(self):
        # 41 fe c1 = inc r9b; 48 fe c0 = inc al (REX.W keeps a byte operand).
        regs = {RAX: 0x1122334455667788, R9: 0x01020304050607FF}
        for m in self.both(b"\x41\xfe\xc1", regs=regs):
            r9 = m.regs[R9] if hasattr(m, "regs") else m.r[R9]
            self.assertEqual(r9, 0x0102030405060700)
            self.assertTrue(m.zf)
        for m in self.both(b"\x48\xfe\xc0", regs=regs):
            self.assertEqual(self.rax(m), 0x1122334455667789)
        # fe c4 = inc ah without REX (refused); fe d0 = FE /2 (no encoding).
        for code in (b"\xfe\xc4", b"\xfe\xd0"):
            with self.assertRaises(VOTE.Reject):
                run_vote(code)
            with self.assertRaises(ROUTER.EmuError):
                run_router(code)

    def test_mov_control(self):
        for m in self.both(b"\x89\xc1", regs={RAX: 0x1122334455667788}):
            rcx = m.regs[RCX] if hasattr(m, "regs") else m.r[RCX]
            self.assertEqual(rcx, 0x55667788)  # mov ecx, eax


if __name__ == "__main__":
    unittest.main()
