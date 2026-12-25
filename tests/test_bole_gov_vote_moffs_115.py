#!/usr/bin/env python3
"""MOV moffs (A0-A3) in the #115 interpreters.

Neither bole_index_writer_115 nor action_wire_gov_vote_codec_115 decoded
the accumulator moffs forms, although both model absolute memory
operands and every other MOV width.  The address is a full 8-byte
immediate with no ModRM byte: A0/A2 move one byte whatever 66h/REX.W
say, A1/A3 follow operand size (66h = 2, plain = 4 with zero-extension
on load, REX.W = 8), upper register bits survive the 8/16-bit loads,
and flags are untouched.  An F3h/F2h prefix is not a moffs encoding and
still fails closed in both subsets.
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


BOLE = load("bole_index_writer_115")
GOV = load("action_wire_gov_vote_codec_115")
CODE = 0x1000
VALUE = 0x1122334455667788
PRESET = 0xAABBCCDDEEFF0011


class GovImage:
    def __init__(self, code):
        self.code = bytes(code)
        self.cache = {}

    def read(self, va, n):
        chunk = bytes(self.code[va - CODE:va - CODE + n]) if va >= CODE else b""
        return chunk + b"\x90" * (n - len(chunk))


class BoleImage:
    def __init__(self, code):
        self.blob = bytes(code) + b"\x90" * 64

    def offset(self, va):
        if not CODE <= va < CODE + len(self.blob):
            raise BOLE.EvidenceError("outside fake image")
        return va - CODE


def moffs(op, addr, prefix=b""):
    return prefix + bytes([op]) + struct.pack("<Q", addr)


def run_gov(code, rax=PRESET, mem=None):
    machine = GOV.Machine(GovImage(code + b"\xc3"), {})
    machine.regs[0] = rax
    for addr, raw in (mem or {}).items():
        for i, byte in enumerate(raw):
            machine.mem[addr + i] = byte
    machine.cf = machine.zf = True
    machine.run(CODE)
    return machine


def run_bole(code, rax=PRESET, mem=None):
    machine = BOLE.Machine(BoleImage(code + b"\xc3"))
    for addr, raw in (mem or {}).items():
        machine.memory.put_bytes(addr, raw)
    machine.cf = machine.zf = True
    result = machine.run(CODE, {BOLE.RAX: rax})
    return machine, result


class MoffsTest(unittest.TestCase):
    def check_loads(self, run, addr):
        mem = {addr: struct.pack("<Q", VALUE)}
        # REX.W A1: full 64-bit load, flags preserved.
        machine, rax = run(moffs(0xA1, addr, b"\x48"), mem=mem)
        self.assertEqual(rax, VALUE)
        self.assertTrue(machine.cf and machine.zf)
        # Plain A1: 32-bit load zero-extends.
        _, rax = run(moffs(0xA1, addr), mem=mem)
        self.assertEqual(rax, 0x55667788)
        # 66h A1: 16-bit load keeps the upper bits.
        _, rax = run(moffs(0xA1, addr, b"\x66"), mem=mem)
        self.assertEqual(rax, (PRESET & ~0xFFFF) | 0x7788)
        # A0 and REX.W A0: byte load keeps the upper bits.
        for prefix in (b"", b"\x48", b"\x66"):
            _, rax = run(moffs(0xA0, addr, prefix), mem=mem)
            self.assertEqual(rax, (PRESET & ~0xFF) | 0x88)

    def check_stores(self, run, addr, read):
        guard = b"\x5a" * 16
        # REX.W A3 stores all eight bytes; neighbours untouched.
        machine, _ = run(moffs(0xA3, addr, b"\x48"), rax=VALUE,
                         mem={addr - 4: guard})
        self.assertEqual(read(machine, addr - 4, 16),
                         guard[:4] + struct.pack("<Q", VALUE) + guard[12:])
        self.assertTrue(machine.cf and machine.zf)
        # Plain A3 stores four bytes, 66h A3 two, A2 / REX.W A2 one.
        for prefix, op, raw in ((b"", 0xA3, struct.pack("<I", 0x55667788)),
                                (b"\x66", 0xA3, struct.pack("<H", 0x7788)),
                                (b"", 0xA2, b"\x88"),
                                (b"\x48", 0xA2, b"\x88")):
            machine, _ = run(moffs(op, addr, prefix), rax=VALUE,
                             mem={addr - 4: guard})
            self.assertEqual(read(machine, addr - 4, 16),
                             guard[:4] + raw + guard[4 + len(raw):])

    def test_gov_loads_and_stores(self):
        addr = 0x1000_1000
        self.check_loads(lambda c, **kw: (lambda m: (m, m.regs[0]))(run_gov(c, **kw)), addr)
        self.check_stores(
            lambda c, **kw: (lambda m: (m, m.regs[0]))(run_gov(c, **kw)), addr,
            lambda m, a, n: bytes(m.mem[a + i] for i in range(n)))

    def test_bole_loads_and_stores(self):
        # Heap base is above 2**32, so a truncated address would fail.
        addr = BOLE.HEAP_BASE + 0x1000
        self.check_loads(run_bole, addr)
        self.check_stores(run_bole, addr,
                          lambda m, a, n: m.memory.bytes_at(a, n))

    def test_decode_length_and_address(self):
        addr = 0x123456789ABCDEF0
        code = moffs(0xA1, addr, b"\x48")
        row = BOLE.decode(lambda va, n: (code + b"\x90" * 16)[:n], CODE)
        self.assertEqual((row.op, row.size, row.width), ("mov", 10, 8))
        self.assertEqual(row.b, ("m", None, None, 1, addr, False))
        ins = GOV.decode(GovImage(code), CODE)
        self.assertEqual((ins.op, ins.length, ins.size, ins.ext),
                         ("mov", 10, 8, "to_reg"))
        self.assertEqual(ins.rm, ("mem", None, None, 1, addr, False))
        ins = GOV.decode(GovImage(moffs(0xA2, addr)), CODE)
        self.assertEqual((ins.length, ins.size, ins.ext), (9, 1, "to_rm"))

    def test_rep_prefix_rejected_and_mov_control(self):
        addr = 0x1000_1000
        with self.assertRaises(GOV.Reject):
            run_gov(moffs(0xA0, addr, b"\xf3"))
        with self.assertRaises(BOLE.EvidenceError):
            run_bole(moffs(0xA0, BOLE.HEAP_BASE + 0x1000, b"\xf3"))
        with self.assertRaises(BOLE.EvidenceError):
            run_bole(moffs(0xA1, BOLE.HEAP_BASE + 0x1000, b"\xf2"))
        # Control: ordinary ModRM MOV still decodes in both.
        self.assertEqual(run_gov(b"\xb8\x2a\x00\x00\x00").regs[0], 42)
        _, rax = run_bole(b"\xb8\x2a\x00\x00\x00")
        self.assertEqual(rax, 42)


if __name__ == "__main__":
    unittest.main()
