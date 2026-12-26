#!/usr/bin/env python3
"""One-operand IMUL r/m (F6/F7 /5) in two #115 ledger tools.

Both interpreters decode the multiply siblings MUL r/m (F7 /4) and
two/three-operand IMUL with an immediate (69/6B), but the
one-operand IMUL fell through to "unlisted f6 /5" / "unlisted
f7 /5" at every width.  The signed full product of the accumulator
and the source lands in AX (r/m8) or DX:AX / EDX:EAX / RDX:RAX;
CF and OF are set iff the high half is not the sign extension of
the low half.  SF/ZF/PF are undefined and stay untouched, as do
the source operand and memory.
"""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("ledger_maps_115"), load("ledger_push_115")]
U64 = (1 << 64) - 1


def run(module, code, regs=None, mem=None):
    insn = module.decode_one(code + b"\xc3" + b"\x90" * 16, 0, 0x1000)
    ret = module.decode_one(b"\xc3" + b"\x90" * 16, 0, 0x1000 + insn.size)
    machine = module.Machine(None, [insn, ret])
    for idx, val in (regs or {}).items():
        machine.regs[idx] = val & U64
    machine.cf = machine.of = True
    machine.zf = machine.sf = True
    machine.pf = False
    if mem is not None:
        arena = machine.arena(64, strict=False)
        machine.regs[3] = arena.base + 16          # rbx
        machine.regs[5] = arena.base + 24          # rbp
        for off, size, val in mem:
            machine.store(arena.base + off, size, val & ((1 << size * 8) - 1))
        machine.arena_base = arena.base
    machine.run(0x1000)
    return machine


class ImulOneOperandTest(unittest.TestCase):
    def test_siblings_run(self):
        for module in MODULES:
            m = run(module, bytes.fromhex("f7e1"), {0: 6, 1: 7})  # mul ecx
            self.assertEqual((m.regs[2], m.regs[0]), (0, 42), module.__name__)
            m = run(module, bytes.fromhex("6bc8fd"), {0: 7})      # imul ecx,eax,-3
            self.assertEqual(m.regs[1], (-21) & 0xffffffff, module.__name__)

    def test_32bit(self):
        for module in MODULES:
            # imul ecx: eax=-5 (junk above), ecx=7 -> edx:eax = -35
            m = run(module, bytes.fromhex("f7e9"),
                    {0: 0xdeadbeef_fffffffb, 1: 7, 2: 0x1111})
            self.assertEqual((m.regs[2], m.regs[0]),
                             (0xffffffff, 0xffffffdd), module.__name__)
            self.assertEqual((m.cf, m.of), (False, False), module.__name__)
            self.assertEqual((m.zf, m.sf, m.pf), (True, True, False))
            self.assertEqual(m.regs[1], 7)          # source intact
            # overflow: 0x40000000 * 4 = 0x1_00000000
            m = run(module, bytes.fromhex("f7e9"), {0: 0x40000000, 1: 4})
            self.assertEqual((m.regs[2], m.regs[0]), (1, 0), module.__name__)
            self.assertEqual((m.cf, m.of), (True, True), module.__name__)

    def test_64bit_and_rex_b(self):
        for module in MODULES:
            m = run(module, bytes.fromhex("48f7e9"), {0: -5, 1: 7})  # imul rcx
            self.assertEqual((m.regs[2], m.regs[0]), (U64, (-35) & U64),
                             module.__name__)
            self.assertEqual((m.cf, m.of), (False, False), module.__name__)
            m = run(module, bytes.fromhex("48f7e9"), {0: 1 << 62, 1: 4})
            self.assertEqual((m.regs[2], m.regs[0]), (1, 0), module.__name__)
            self.assertEqual((m.cf, m.of), (True, True), module.__name__)
            # 49 f7 e9 = imul r9 (REX.W+B extends the r/m field)
            m = run(module, bytes.fromhex("49f7e9"), {0: 6, 9: -7, 1: 99})
            self.assertEqual((m.regs[2], m.regs[0]), (U64, (-42) & U64),
                             module.__name__)
            self.assertEqual(m.regs[9], (-7) & U64, module.__name__)

    def test_16bit_and_8bit(self):
        for module in MODULES:
            # imul cx: ax=-5, cx=7 -> dx:ax=-35, upper halves preserved
            m = run(module, bytes.fromhex("66f7e9"),
                    {0: 0xaaaa_0000_0000_fffb, 1: 7, 2: 0xbbbb_0000_0000_1111})
            self.assertEqual(m.regs[0], 0xaaaa_0000_0000_ffdd, module.__name__)
            self.assertEqual(m.regs[2], 0xbbbb_0000_0000_ffff, module.__name__)
            self.assertEqual((m.cf, m.of), (False, False), module.__name__)
            m = run(module, bytes.fromhex("66f7e9"), {0: 0x4000, 1: 4})
            self.assertEqual((m.regs[2] & 0xffff, m.regs[0] & 0xffff), (1, 0))
            self.assertEqual((m.cf, m.of), (True, True), module.__name__)
            # imul cl: al=-5, cl=7 -> ax=-35, rdx untouched
            m = run(module, bytes.fromhex("f6e9"),
                    {0: 0xaaaa_0000_0000_00fb, 1: 7, 2: 0x1234})
            self.assertEqual(m.regs[0], 0xaaaa_0000_0000_ffdd, module.__name__)
            self.assertEqual(m.regs[2], 0x1234, module.__name__)
            self.assertEqual((m.cf, m.of), (False, False), module.__name__)
            # al=-128, cl=-1 -> ax=128: AH is not AL's sign extension
            m = run(module, bytes.fromhex("f6e9"), {0: 0x80, 1: 0xff})
            self.assertEqual(m.regs[0] & 0xffff, 128, module.__name__)
            self.assertEqual((m.cf, m.of), (True, True), module.__name__)

    def test_memory_and_self_source(self):
        for module in MODULES:
            # 48 f7 2b = imul qword [rbx]; source qword -7, rax=6
            m = run(module, bytes.fromhex("48f72b"), {0: 6},
                    mem=[(16, 8, -7)])
            self.assertEqual((m.regs[2], m.regs[0]), (U64, (-42) & U64),
                             module.__name__)
            self.assertEqual(m.load(m.arena_base + 16, 8), (-7) & U64)
            # f7 6d f8 = imul dword [rbp-8]; source 7, eax=-5
            m = run(module, bytes.fromhex("f76df8"), {0: -5},
                    mem=[(16, 4, 7)])
            self.assertEqual((m.regs[2], m.regs[0]),
                             (0xffffffff, 0xffffffdd), module.__name__)
            # imul rax / imul rdx: source read before either half is written
            m = run(module, bytes.fromhex("48f7e8"), {0: -5})
            self.assertEqual((m.regs[2], m.regs[0]), (0, 25), module.__name__)
            m = run(module, bytes.fromhex("48f7ea"), {0: 6, 2: -7})
            self.assertEqual((m.regs[2], m.regs[0]), (U64, (-42) & U64),
                             module.__name__)

    def test_neighbours_still_rejected(self):
        for module in MODULES:
            for hexs in ("f7f9", "f7f1", "f6f1", "f6e1", "f7c8"):
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hexs)):
                    module.decode_one(bytes.fromhex(hexs) + b"\x90" * 16,
                                      0, 0x1000)


if __name__ == "__main__":
    unittest.main()
