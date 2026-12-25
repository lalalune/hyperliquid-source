#!/usr/bin/env python3
"""Standalone tests: push/pop r16, movaps/movdqa alignment, movlps mod=3,
lea mod=3 in book_peer_links_115 and bridge_event_name_codec_115 (#115)."""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for name in ("elf_index", "fde_extents"):
    stub = types.ModuleType(name)
    stub.sections = lambda data: []
    stub.eh_frame_records = lambda blob, secs: (None, [])
    sys.modules.setdefault(name, stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


book = load("book_peer_links_115")
bridge = load("bridge_event_name_codec_115")


def book_row(code):
    data = bytes(code) + b"\xcc" * 16
    return book.decode(lambda va, n: data[va:va + n], 0)


def book_machine():
    m = book.Machine(None)
    m.regs[book.RSP] = book.STACK_TOP - 0x100
    return m


class BookTests(unittest.TestCase):
    def test_push_pop_r16_slot_and_upper_preserve(self):
        m = book_machine()
        rsp0 = m.regs[book.RSP]
        m.regs[book.RAX] = 0x1122334455667788
        m.regs[book.RCX] = 0xAABBCCDDEEFF0000
        m.step(book_row([0x66, 0x50]))  # push ax
        self.assertEqual(m.regs[book.RSP], rsp0 - 2)
        m.step(book_row([0x66, 0x59]))  # pop cx
        self.assertEqual(m.regs[book.RSP], rsp0)
        self.assertEqual(m.regs[book.RCX], 0xAABBCCDDEEFF7788)

    def test_push_pop_sp_r16(self):
        m = book_machine()
        rsp0 = m.regs[book.RSP]
        m.step(book_row([0x66, 0x54]))  # push sp (pre-decrement value)
        self.assertEqual(m.memory.read(m.regs[book.RSP], 2), rsp0 & 0xFFFF)
        m.step(book_row([0x66, 0x5C]))  # pop sp
        self.assertEqual(m.regs[book.RSP], rsp0)

    def test_push_pop_r64_control(self):
        m = book_machine()
        rsp0 = m.regs[book.RSP]
        m.regs[book.RAX] = 0x1122334455667788
        m.step(book_row([0x50]))
        self.assertEqual(m.regs[book.RSP], rsp0 - 8)
        m.step(book_row([0x59]))
        self.assertEqual(m.regs[book.RCX], 0x1122334455667788)

    def test_movaps_movdqa_alignment(self):
        for code in ([0x0F, 0x28, 0x00], [0x0F, 0x29, 0x00],
                     [0x66, 0x0F, 0x6F, 0x00], [0x66, 0x0F, 0x7F, 0x00]):
            m = book_machine()
            m.regs[book.RAX] = book.HEAP_BASE + 1
            with self.assertRaises(book.Halt):
                m.step(book_row(code))
            m.regs[book.RAX] = book.HEAP_BASE  # aligned control
            m.step(book_row(code))

    def test_movups_movdqu_unaligned_ok(self):
        for code in ([0x0F, 0x10, 0x00], [0xF3, 0x0F, 0x6F, 0x00]):
            m = book_machine()
            m.regs[book.RAX] = book.HEAP_BASE + 1
            m.step(book_row(code))

    def test_movlps_register_operand_refused(self):
        with self.assertRaises(book.EvidenceError):
            book_row([0x66, 0x0F, 0x13, 0xC0])  # movlps rax, xmm0 (#UD)
        m = book_machine()  # memory control
        m.regs[book.RAX] = book.HEAP_BASE
        m.xmm[0] = 0x1122334455667788
        m.step(book_row([0x66, 0x0F, 0x13, 0x00]))
        self.assertEqual(m.memory.read(book.HEAP_BASE, 8), 0x1122334455667788)


class StubImage:
    def __init__(self, code, base=0x1000):
        self.code, self.base, self.cache = bytes(code), base, {}

    def read(self, va, n):
        chunk = self.code[va - self.base:va - self.base + n]
        return chunk + b"\xcc" * (n - len(chunk))


class BridgeTests(unittest.TestCase):
    def test_lea_mod3_refused_memory_ok(self):
        with self.assertRaises(bridge.Reject):
            bridge.decode(StubImage([0x8D, 0xC0]), 0x1000)  # lea eax, eax
        ins = bridge.decode(StubImage([0x8D, 0x00]), 0x1000)  # lea eax, [rax]
        self.assertEqual(ins.op, "lea")

    def test_push_pop_r16(self):
        # push ax; pop cx; ret
        m = bridge.Machine(StubImage([0x66, 0x50, 0x66, 0x59, 0xC3]), {})
        m.regs[0] = 0x1122334455667788
        m.regs[1] = 0xAABBCCDDEEFF0000
        m.run(0x1000)  # run() itself checks the stack balances
        self.assertEqual(m.regs[1], 0xAABBCCDDEEFF7788)

    def test_push_pop_r64_control(self):
        m = bridge.Machine(StubImage([0x50, 0x59, 0xC3]), {})
        m.regs[0] = 0x1122334455667788
        m.run(0x1000)
        self.assertEqual(m.regs[1], 0x1122334455667788)


if __name__ == "__main__":
    unittest.main()
