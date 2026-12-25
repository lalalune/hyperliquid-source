#!/usr/bin/env python3
"""Mandatory-prefix order and 66h stack/branch forms (#115).

The last of 66/F2/F3 is the mandatory SSE prefix: f3 66 0f 6f is movdqa
(aligned), 66 f3 0f 6f is movdqu, f2 66 0f 10 is movupd (not movsd) and
f2 f3 0f 10 is movss.  66 50/58 push/pop a 16-bit operand; 66h branch
forms must not run with 64-bit semantics.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for name, attrs in (("elf_index", {"sections": lambda blob: []}),
                    ("fde_extents", {"eh_frame_records": lambda blob, secs: []})):
    stub = types.ModuleType(name)
    for key, value in attrs.items():
        setattr(stub, key, value)
    sys.modules.setdefault(name, stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("const_name_flow_115"), load("bole_index_writer_115")]


def decode(mod, hexbytes, va=0x1000):
    code = bytes.fromhex(hexbytes)
    return mod.decode(lambda addr, count: code.ljust(16, b"\x90")[:count], va)


class PrefixOrderPush16(unittest.TestCase):
    def test_last_mandatory_prefix_wins(self):
        for mod in MODULES:
            # f3 66 0f 6f 00: movdqa (aligned), not movdqu
            self.assertEqual(decode(mod, "f3660f6f00").op, "movaps")
            # 66 f3 0f 6f 00: movdqu (unaligned)
            self.assertEqual(decode(mod, "66f30f6f00").op, "movx")
            # bare 66 0f 6f / f3 0f 6f controls
            self.assertEqual(decode(mod, "660f6f00").op, "movaps")
            self.assertEqual(decode(mod, "f30f6f00").op, "movx")
            # f2 66 0f 10 00: movupd 16-byte, not movsd; 66 f2: movsd
            row = decode(mod, "f2660f1000")
            self.assertEqual((row.op, row.width), ("movx", 16))
            self.assertEqual(decode(mod, "66f20f1000").op, "movsd")
            # f2 f3 0f 10 00: movss; f3 f2: movsd
            self.assertEqual(decode(mod, "f2f30f1000").op, "movss")
            self.assertEqual(decode(mod, "f3f20f1000").op, "movsd")
            # bare 0f 28 movaps is aligned in both tools
            self.assertEqual(decode(mod, "0f2800").op, "movaps")
            # f3 66 0f 28: movapd; 66 f3 0f 28: invalid mandatory prefix
            self.assertEqual(decode(mod, "f3660f2800").op, "movaps")
            with self.assertRaises(mod.EvidenceError):
                decode(mod, "66f30f2800")
            # 66 f2 0f 2a c0: cvtsi2sd from r/m32, not r/m16
            row = decode(mod, "66f20f2ac0")
            self.assertEqual((row.op, row.width), ("cvtsi2sd", 4))

    def test_movdqa_unaligned_refused_at_run(self):
        for mod in MODULES:
            machine = mod.Machine(None)
            machine.regs[mod.RAX] = mod.HEAP_BASE + 1
            with self.assertRaises(mod.Halt):
                machine.step(decode(mod, "f3660f6f00"))
            machine.regs[mod.RAX] = mod.HEAP_BASE
            machine.step(decode(mod, "f3660f6f00"))  # aligned control
            machine.regs[mod.RAX] = mod.HEAP_BASE + 1
            machine.step(decode(mod, "66f30f6f00"))  # movdqu control

    def test_push_pop_r16_two_bytes(self):
        for mod in MODULES:
            machine = mod.Machine(None)
            top = mod.STACK_TOP - 0x100
            machine.regs[mod.RSP] = top
            machine.regs[mod.RAX] = 0x1122334455667788
            machine.step(decode(mod, "6650"))  # push ax
            self.assertEqual(machine.regs[mod.RSP], top - 2)
            self.assertEqual(machine.memory.read(top - 2, 2), 0x7788)
            machine.regs[mod.RBX] = 0xAABBCCDDEEFF0011
            machine.step(decode(mod, "665b"))  # pop bx: upper bits preserved
            self.assertEqual(machine.regs[mod.RSP], top)
            self.assertEqual(machine.regs[mod.RBX], 0xAABBCCDDEEFF7788)
            # 64-bit controls
            machine.step(decode(mod, "50"))
            self.assertEqual(machine.regs[mod.RSP], top - 8)
            machine.step(decode(mod, "58"))
            self.assertEqual(machine.regs[mod.RSP], top)
            self.assertEqual(machine.regs[mod.RAX], 0x1122334455667788)

    def test_66h_branch_forms_refused(self):
        for mod in MODULES:
            for code in ("66c3", "667401", "66eb01", "66e800000000",
                         "66e900000000", "660f8400000000", "66ffd0", "66ffe0"):
                with self.assertRaises(mod.EvidenceError, msg=code):
                    decode(mod, code)
            # controls still decode
            for code, op in (("c3", "ret"), ("7401", "jcc"), ("eb01", "jmp"),
                             ("e800000000", "call"), ("ffd0", "calli"),
                             ("ffe0", "jmpi"), ("66ffc0", "inc")):
                self.assertEqual(decode(mod, code).op, op, code)


if __name__ == "__main__":
    unittest.main()
