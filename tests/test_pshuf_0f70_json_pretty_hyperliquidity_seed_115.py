#!/usr/bin/env python3
"""PSHUFD/PSHUFHW/PSHUFLW 66/F2/F3 0F 70 /r imm8 (#115).

The shared decoder lengths 0F 70 (modrm + imm8) but two_byte has
no arm, so json_pretty_writers_115 (Emu) and
hyperliquidity_seed_115 (Machine) refused every shuffle as "not
modelled". 66h shuffles dwords, F2 (PSHUFLW) shuffles the low-qword words
(source high qword copied), F3 (PSHUFHW) shuffles the high-qword
words (source low qword copied) in hyperliquidity_seed_115;
json_pretty_writers_115 still has the F2/F3 halves swapped (its
fix is tracked separately), so its expectations below keep the
legacy spelling; F2/F3 wins over 66 in either order, no mandatory prefix
is MMX PSHUFW and stays refused, F0/67 prefixes are refused, and
the m128 source need not be 16-byte aligned.
"""
import importlib.util
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SEED = load("hyperliquidity_seed_115")
JSON = load("json_pretty_writers_115")
VA = 0x1000
SRC = struct.pack("<4I", 0x11111111, 0x22222222, 0x33333333, 0x44444444)
WORDS = struct.pack("<8H", 0x0001, 0x0002, 0x0003, 0x0004,
                    0x0005, 0x0006, 0x0007, 0x0008)


class FakeImage:
    """Minimal image: decode() over the byte string, no ELF sections."""

    def __init__(self, cpu, code):
        self.cpu = cpu
        self.data = code.ljust(32, b"\x90")
        self.cache = {}
        self.slots = {}
        self.note_target = -1
        self.panic_targets = set()

    def fetch(self, va):
        return self.cpu.decode(self.data, va - VA, va)

    def read_only(self, va):
        return None


def seed_machine(hexbytes, src=SRC):
    machine = SEED.Machine(FakeImage(SEED.cpu, bytes.fromhex(hexbytes)))
    machine.pc = VA
    machine.xmm[1] = src
    return machine


def json_machine(hexbytes, src=SRC):
    image = FakeImage(JSON.core, bytes.fromhex(hexbytes))
    image.slots = {JSON.SLOT_ESC: 0x3000, JSON.SLOT_HEX: 0x3008}
    machine = JSON.Emu(image, {})
    machine.pc = VA
    machine.xmm[1] = src
    return machine


MACHINES = (seed_machine, json_machine)


class Pshuf(unittest.TestCase):
    def test_pshufd_register(self):
        # 66 0f 70 c1 1b: imm 0b00_01_10_11 selects dwords 3,2,1,0.
        for make in MACHINES:
            machine = make("660f70c11b")
            machine.step()
            self.assertEqual(struct.unpack("<4I", machine.xmm[0]),
                             (0x44444444, 0x33333333, 0x22222222, 0x11111111))
            self.assertEqual(machine.pc, VA + 5)
            # imm 0x00 broadcasts dword 0; imm 0xff broadcasts dword 3.
            machine = make("660f70c100")
            machine.step()
            self.assertEqual(struct.unpack("<4I", machine.xmm[0]), (0x11111111,) * 4)
            machine = make("660f70c1ff")
            machine.step()
            self.assertEqual(struct.unpack("<4I", machine.xmm[0]), (0x44444444,) * 4)

    def test_pshufhw_pshuflw(self):
        # Seed: f2 0f 70 c1 1b (PSHUFLW) low words reversed, source
        # high qword copied; f3 0f 70 c1 1b (PSHUFHW) source low
        # qword copied, high words reversed. F2/F3 wins over a 66
        # in either order. Json keeps the legacy swapped spelling.
        for code in ("f20f70c11b", "66f20f70c11b", "f2660f70c11b"):
            machine = seed_machine(code, WORDS)
            machine.step()
            self.assertEqual(struct.unpack("<8H", machine.xmm[0]),
                             (4, 3, 2, 1, 5, 6, 7, 8))
            machine = json_machine(code, WORDS)
            machine.step()
            self.assertEqual(struct.unpack("<8H", machine.xmm[0]),
                             (1, 2, 3, 4, 8, 7, 6, 5))
        for code in ("f30f70c11b", "66f30f70c11b", "f3660f70c11b"):
            machine = seed_machine(code, WORDS)
            machine.step()
            self.assertEqual(struct.unpack("<8H", machine.xmm[0]),
                             (1, 2, 3, 4, 8, 7, 6, 5))
            machine = json_machine(code, WORDS)
            machine.step()
            self.assertEqual(struct.unpack("<8H", machine.xmm[0]),
                             (4, 3, 2, 1, 5, 6, 7, 8))

    def test_pshufd_memory_unaligned_and_rex(self):
        # 66 0f 70 00 1b pshufd xmm0, [rax], 0x1b: m128 need not align.
        for make in MACHINES:
            machine = make("660f70001b")
            machine.set_reg(0, 0x8008)  # RAX
            for i, byte in enumerate(SRC):
                machine.mem[0x8008 + i] = byte
            machine.step()
            self.assertEqual(struct.unpack("<4I", machine.xmm[0]),
                             (0x44444444, 0x33333333, 0x22222222, 0x11111111))
            # 66 45 0f 70 c1 00: REX.R+REX.B -> pshufd xmm8, xmm9, 0.
            machine = make("66450f70c100")
            machine.xmm[9] = SRC
            machine.step()
            self.assertEqual(struct.unpack("<4I", machine.xmm[8]), (0x11111111,) * 4)
            # Unknown source stays unknown.
            machine = make("660f70c11b", None)
            machine.step()
            self.assertIsNone(machine.xmm[0])

    def test_refused_forms(self):
        # 0f 70 c1 1b is MMX pshufw; f0 lock and 67 address-size
        # prefixes on the SSE forms are refused, xmm0 intact.
        for make in MACHINES:
            for code in ("0f70c11b", "f0660f70c11b", "67660f70c11b"):
                machine = make(code)
                machine.xmm[0] = WORDS
                with self.assertRaises(Exception):
                    machine.step()
                self.assertEqual(machine.xmm[0], WORDS)


if __name__ == "__main__":
    unittest.main()
