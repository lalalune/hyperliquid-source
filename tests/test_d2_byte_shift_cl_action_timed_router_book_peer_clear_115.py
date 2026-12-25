#!/usr/bin/env python3
"""D2 byte shift/rotate by CL in the #115 interpreters.

action_timed_router_115 and book_peer_clear_115 decoded the
shift/rotate group by 1 (D0/D1), by imm8 (C0/C1) and by CL at
operand width (D3), but not D2, the byte form by CL: every D2
encoding fell through to "undecodable opcode".  D2 is the same
group-2 operation at width 1 with the count in CL (masked to
5 bits); the existing rol/ror/shl/shr/sar execution already
handles width 1, including upper-bit preservation.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name, _attr in (("elf_index", "sections"), ("fde_extents", "eh_frame_records")):
    _stub = types.ModuleType(_name)
    setattr(_stub, _attr, lambda *args: [])
    sys.modules.setdefault(_name, _stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = (load("action_timed_router_115"), load("book_peer_clear_115"))
CODE = 0x100000


def run(module, code, rax=0, rcx=0, rbx=0):
    machine = module.Machine(None)
    machine.regs[module.RAX] = rax
    machine.regs[module.RCX] = rcx
    machine.regs[module.RBX] = rbx
    machine.cf = machine.of = machine.zf = machine.sf = machine.pf = False
    padded = code.ljust(0x40, b"\x90")
    row = module.decode(lambda va, n: padded[va - CODE:va - CODE + n], CODE)
    nxt = machine.step(row)
    return machine, row, nxt


class D2ByteShiftCl(unittest.TestCase):
    def check(self, code, rax, rcx, want, cf, of):
        for module in MODULES:
            machine, row, nxt = run(module, code, rax=rax, rcx=rcx)
            self.assertEqual(row.width, 1, module.__name__)
            self.assertEqual(machine.regs[module.RAX], want, module.__name__)
            self.assertEqual((machine.cf, machine.of), (cf, of), module.__name__)
            self.assertEqual(nxt, CODE + len(code), module.__name__)

    def test_rol_ror_al_cl(self):
        self.check(b"\xd2\xc0", 0x123456789ABCDE81, 1, 0x123456789ABCDE03, True, True)
        self.check(b"\xd2\xc8", 0x123456789ABCDE01, 1, 0x123456789ABCDE80, True, True)

    def test_shl_shr_sar_al_cl(self):
        self.check(b"\xd2\xe0", 0x81, 1, 0x02, True, True)
        self.check(b"\xd2\xe8", 0x81, 1, 0x40, True, True)
        self.check(b"\xd2\xf8", 0x81, 1, 0xC0, True, False)
        self.check(b"\xd2\xf8", 0x7F, 2, 0x1F, True, False)

    def test_count_masked_to_five_bits(self):
        # CL=33 masks to 1 for a byte rotate, so OF is defined again.
        self.check(b"\xd2\xc0", 0x81, 33, 0x03, True, True)
        self.check(b"\xd2\xe0", 0xFF, 8, 0x00, True, False)

    def test_count_zero_leaves_value_and_flags(self):
        for module in MODULES:
            machine, _, _ = run(module, b"\xd2\xe0", rax=0x81, rcx=32)
            self.assertEqual(machine.regs[module.RAX], 0x81)
            self.assertFalse(machine.cf or machine.of or machine.zf)

    def test_memory_destination(self):
        for module in MODULES:
            machine = module.Machine(None)
            machine.regs[module.RBX] = module.HEAP_BASE
            machine.regs[module.RCX] = 1
            machine.memory.write(module.HEAP_BASE, 1, 0x81)
            code = b"\xd2\x23".ljust(0x40, b"\x90")  # shl byte [rbx], cl
            row = module.decode(lambda va, n: code[va - CODE:va - CODE + n], CODE)
            machine.step(row)
            self.assertEqual(machine.memory.read(module.HEAP_BASE, 1), 0x02)
            self.assertTrue(machine.cf)

    def test_high_byte_refused_without_rex(self):
        for module in MODULES:
            code = b"\xd2\xe4".ljust(0x40, b"\x90")  # shl ah, cl
            with self.assertRaises(module.EvidenceError):
                module.decode(lambda va, n: code[va - CODE:va - CODE + n], CODE)


if __name__ == "__main__":
    unittest.main()
