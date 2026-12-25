#!/usr/bin/env python3
"""MOVBE (0F 38 F0/F1) in the #115 interpreters.

Neither action_timed_router_115 nor book_peer_clear_115 decoded the
three-byte MOVBE forms, although both model memory operands at every
width and the plain MOV load/store pair.  MOVBE moves between a register
and memory with the bytes reversed: F0 loads, F1 stores, the operand
size follows 66h (2) / plain (4, zero-extending on load) / REX.W (8),
upper register bits survive a 16-bit load, flags are untouched, and the
r/m operand must be memory (mod=3 is #UD).  An F2h prefix makes this
opcode space CRC32, not MOVBE, and still fails closed in both subsets.
"""
import importlib.util
import pathlib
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


TIMED = load("action_timed_router_115")
BOOK = load("book_peer_clear_115")
CODE = 0x1000
DATA = 0x600001000  # inside both tools' heap window
PRESET = 0xAABBCCDDEEFF0011
MODULES = (TIMED, BOOK)


class Image:
    def __init__(self, code):
        self.blob = bytes(code) + b"\x90" * 64

    def offset(self, va):
        if not CODE <= va < CODE + len(self.blob):
            raise TIMED.EvidenceError("outside fake image")
        return va - CODE

    def range_offset(self, va, count):
        return self.offset(va)


def run(module, code, rax=PRESET, mem=None, extra=None):
    machine = module.Machine(Image(code + b"\xc3"))
    for addr, raw in (mem or {}).items():
        machine.memory.put_bytes(addr, raw)
    machine.cf = machine.zf = True
    args = {0: rax, 6: DATA}  # rax preset, rsi = DATA
    args.update(extra or {})
    machine.run(CODE, args)
    return machine


class MovbeTest(unittest.TestCase):
    def test_load_widths(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # movbe eax, [rsi]: bytes 01 02 03 04 -> 0x01020304,
                # zero-extended over the preset upper half.
                m = run(module, bytes.fromhex("0f38f006"),
                        mem={DATA: bytes.fromhex("01020304")})
                self.assertEqual(m.regs[0], 0x01020304)
                self.assertTrue(m.cf and m.zf)  # flags untouched
                # movbe rax, [rsi]: 01..08 -> 0x0102030405060708.
                m = run(module, bytes.fromhex("480f38f006"),
                        mem={DATA: bytes.fromhex("0102030405060708")})
                self.assertEqual(m.regs[0], 0x0102030405060708)
                # movbe ax, [rsi]: 01 02 -> 0x0102, upper bits preserved.
                m = run(module, bytes.fromhex("660f38f006"),
                        mem={DATA: bytes.fromhex("0102")})
                self.assertEqual(m.regs[0], (PRESET & ~0xFFFF) | 0x0102)

    def test_store_widths(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # movbe [rsi], eax with eax=0x11223344 stores 11 22 33 44;
                # guard bytes either side survive.
                m = run(module, bytes.fromhex("0f38f106"), rax=0xAABBCCDD11223344,
                        mem={DATA - 1: b"\xff" * 10})
                self.assertEqual(m.memory.bytes_at(DATA - 1, 10),
                                 bytes.fromhex("ff11223344ffffffffff"))
                # movbe [rsi], rax stores the full reversed qword.
                m = run(module, bytes.fromhex("480f38f106"),
                        rax=0x1122334455667788)
                self.assertEqual(m.memory.bytes_at(DATA, 8),
                                 bytes.fromhex("1122334455667788"))
                # movbe [rsi], ax stores only the reversed low word.
                m = run(module, bytes.fromhex("660f38f106"), rax=PRESET,
                        mem={DATA: b"\xff" * 4})
                self.assertEqual(m.memory.bytes_at(DATA, 4),
                                 bytes.fromhex("0011ffff"))

    def test_addressing_and_rex(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # movbe eax, [rsi+8] (disp8).
                m = run(module, bytes.fromhex("0f38f04608"),
                        mem={DATA + 8: bytes.fromhex("deadbeef")})
                self.assertEqual(m.regs[0], 0xDEADBEEF)
                # movbe r8d, [rsi] (REX.R) and movbe eax, [r8] (REX.B).
                m = run(module, bytes.fromhex("440f38f006"),
                        mem={DATA: bytes.fromhex("01020304")})
                self.assertEqual(m.regs[8], 0x01020304)
                m = run(module, bytes.fromhex("410f38f000"),
                        mem={DATA: bytes.fromhex("01020304")}, extra={8: DATA})
                self.assertEqual(m.regs[0], 0x01020304)

    def test_decode_shape(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                for code, size, width in (("0f38f006", 4, 4),
                                          ("480f38f106", 5, 8),
                                          ("660f38f006", 5, 2)):
                    raw = bytes.fromhex(code)
                    row = module.decode(lambda va, n, raw=raw: (raw + b"\x90" * 16)[:n], CODE)
                    self.assertEqual((row.op, row.size, row.width),
                                     ("movbe", size, width))

    def test_rejections_and_control(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # mod=3 (register operand) is #UD for MOVBE.
                with self.assertRaises(module.EvidenceError):
                    run(module, bytes.fromhex("0f38f0c6"))
                # F2h is CRC32's prefix, F3h is invalid here: both refused.
                for code in ("f20f38f006", "f30f38f006", "0f38f206"):
                    with self.assertRaises(module.EvidenceError):
                        run(module, bytes.fromhex(code))
                # Control: plain mov eax, [rsi] still little-endian.
                m = run(module, bytes.fromhex("8b06"),
                        mem={DATA: bytes.fromhex("01020304")})
                self.assertEqual(m.regs[0], 0x04030201)


if __name__ == "__main__":
    unittest.main()
