#!/usr/bin/env python3
"""XADD (0F C0 / 0F C1) in the order-value-gate and re006 tif-codec
x86-64 interpreters (node #115).

Both interpreters refused XADD: order_value_gate_115 decoded the
two-byte form but its two_byte() fell through to "not modelled", and
re006_tif_codec_115's decode() raised Reject("unsupported opcode
0xfc0/0xfc1"). XADD r/m, reg computes temp = dest + src, stores the
old dest into reg and temp into dest, with ADD flags.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
BASE = 0x10000


def load(name):
    # re006 imports the shared ELF parsers at module level; stub them,
    # these tests drive the interpreters on synthetic bytes only.
    for stub in ("elf_index", "fde_extents"):
        sys.modules.setdefault(stub, types.ModuleType(stub))
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = load("order_value_gate_115")
tif = load("re006_tif_codec_115")


class GateImage:
    def __init__(self, code):
        self.data = bytes(code) + b"\x90" * 16

    def fetch(self, va):
        return gate.decode(self.data, va - BASE, va)


def gate_run(code, regs=None, mem=None):
    machine = gate.Machine(GateImage(code), 0, 0)
    for reg, value in (regs or {}).items():
        machine.regs[reg] = gate.const(value)
    for addr, byte in (mem or {}).items():
        machine.mem[addr] = byte
    machine.pc = BASE
    machine.step()
    return machine


class TifImage:
    def __init__(self, code):
        self.code = bytes(code)
        self.cache = {}

    def read(self, va, n):
        chunk = self.code[va - BASE:va - BASE + n]
        return chunk + b"\x90" * (n - len(chunk))


def tif_run(code, regs=None, mem=None):
    machine = tif.Machine(TifImage(bytes(code) + b"\xc3"), {})
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for addr, value, size in (mem or []):
        machine.store(addr, value, size)
    machine.run(BASE)
    return machine


class XaddTest(unittest.TestCase):
    def test_32bit_reg_overflow_flags(self):
        # 0f c1 c8: xadd eax, ecx
        code = bytes.fromhex("0fc1c8")
        m = gate_run(code, {0: 0x7FFFFFFF, 1: 1})
        self.assertEqual(m.regs[0].v, 0x80000000)
        self.assertEqual(m.regs[1].v, 0x7FFFFFFF)
        # flags: CF, ZF, SF, OF, PF (low byte 0x00, even parity)
        self.assertEqual(m.flags, [False, False, True, True, True])
        t = tif_run(code, {0: 0x7FFFFFFF, 1: 1})
        self.assertEqual(t.regs[0], 0x80000000)
        self.assertEqual(t.regs[1], 0x7FFFFFFF)
        self.assertEqual((t.cf, t.zf, t.sf, t.of), (False, False, True, True))

    def test_byte_memory_carry_and_upper_bits(self):
        # 0f c0 01: xadd byte [rcx], al
        code = bytes.fromhex("0fc001")
        m = gate_run(code, {0: 0x123456789ABCDEFF, 1: 0x1000}, {0x1000: 0x02})
        self.assertEqual(m.mem[0x1000], 0x01)
        self.assertEqual(m.regs[0].v, 0x123456789ABCDE02)
        self.assertEqual(m.flags, [True, False, False, False, False])  # 0x01 odd parity
        t = tif_run(code, {0: 0x123456789ABCDEFF, 1: 0x10000000},
                    [(0x10000000, 0x02, 1)])
        self.assertEqual(t.load(0x10000000, 1), 0x01)
        self.assertEqual(t.regs[0], 0x123456789ABCDE02)
        self.assertEqual((t.cf, t.zf, t.sf, t.of), (True, False, False, False))

    def test_64bit_wrap_and_16bit_preserve(self):
        # 48 0f c1 c8: xadd rax, rcx
        code = bytes.fromhex("480fc1c8")
        for run in (gate_run, tif_run):
            m = run(code, {0: (1 << 64) - 1, 1: 1})
            self.assertEqual(m.regs[0].v if run is gate_run else m.regs[0], 0)
            self.assertEqual(m.regs[1].v if run is gate_run else m.regs[1], (1 << 64) - 1)
        # 66 0f c1 c8: xadd ax, cx preserves the upper 48 bits
        code = bytes.fromhex("660fc1c8")
        m = gate_run(code, {0: 0x123456789ABC0001, 1: 0xFFFF0002})
        self.assertEqual(m.regs[0].v, 0x123456789ABC0003)
        self.assertEqual(m.regs[1].v, 0xFFFF0001)
        t = tif_run(code, {0: 0x123456789ABC0001, 1: 0xFFFF0002})
        self.assertEqual(t.regs[0], 0x123456789ABC0003)
        self.assertEqual(t.regs[1], 0xFFFF0001)

    def test_same_register_doubles(self):
        # 0f c1 c0: xadd eax, eax
        code = bytes.fromhex("0fc1c0")
        self.assertEqual(gate_run(code, {0: 21}).regs[0].v, 42)
        self.assertEqual(tif_run(code, {0: 21}).regs[0], 42)

    def test_memory_base_is_source_register(self):
        # 0f c1 09: xadd [rcx], ecx -- the address is the old rcx even
        # though ecx receives the old destination value.
        code = bytes.fromhex("0fc109")
        mem = {0x1000 + i: b for i, b in enumerate((5).to_bytes(4, "little"))}
        m = gate_run(code, {1: 0x1000}, mem)
        self.assertEqual(m.regs[1].v, 5)
        self.assertEqual(int.from_bytes(bytes(m.mem[0x1000 + i] for i in range(4)),
                                        "little"), 0x1005)
        t = tif_run(code, {1: 0x10000000}, [(0x10000000, 5, 4)])
        self.assertEqual(t.regs[1], 5)
        self.assertEqual(t.load(0x10000000, 4), 0x10000005)

    def test_rex_byte_and_high_byte_refusal(self):
        # 41 0f c0 c8: xadd r8b, cl
        code = bytes.fromhex("410fc0c8")
        m = gate_run(code, {1: 3, 8: 4})
        self.assertEqual(m.regs[8].v, 7)
        self.assertEqual(m.regs[1].v, 4)
        t = tif_run(code, {1: 3, 8: 4})
        self.assertEqual(t.regs[8], 7)
        self.assertEqual(t.regs[1], 4)
        # Without REX, byte registers 4-7 are ah/ch/dh/bh: refused.
        for code in (bytes.fromhex("0fc0e0"),   # xadd al, ah
                     bytes.fromhex("0fc0c4")):  # xadd ah, al
            with self.assertRaises(gate.ToolError):
                gate_run(code, {0: 1})
            with self.assertRaises(tif.Reject):
                tif_run(code, {0: 1})

    def test_control_add_still_works(self):
        # 01 c8: add eax, ecx
        code = bytes.fromhex("01c8")
        self.assertEqual(gate_run(code, {0: 2, 1: 3}).regs[0].v, 5)
        self.assertEqual(tif_run(code, {0: 2, 1: 3}).regs[0], 5)


if __name__ == "__main__":
    unittest.main()
