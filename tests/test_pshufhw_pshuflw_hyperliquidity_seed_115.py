#!/usr/bin/env python3
"""PSHUFLW/PSHUFHW (F2/F3 0F 70) in hyperliquidity_seed_115 (#115).

F2 0F 70 is PSHUFLW: the low-qword words are shuffled and the
source high qword is copied. F3 0F 70 is PSHUFHW: the source low
qword is copied and the high-qword words are shuffled. The seed
Machine had the two halves swapped and, lacking a return after
writing the result, fell through to the shared evaluator, which
refused every 0F 70 shuffle as not modelled.
"""
import importlib.util
import pathlib
import struct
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


SEED = load("hyperliquidity_seed_115")
VA = 0x1000
WORDS = struct.pack("<8H", 1, 2, 3, 4, 5, 6, 7, 8)


class FakeImage:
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


def machine(hexbytes, src=WORDS):
    m = SEED.Machine(FakeImage(SEED.cpu, bytes.fromhex(hexbytes)))
    m.pc = VA
    m.xmm[1] = src
    return m


class PshufSeed(unittest.TestCase):
    def test_pshuflw_f2_shuffles_low_words(self):
        for code in ("f20f70c11b", "66f20f70c11b", "f2660f70c11b"):
            m = machine(code)
            m.step()
            self.assertEqual(struct.unpack("<8H", m.xmm[0]),
                             (4, 3, 2, 1, 5, 6, 7, 8))
            self.assertEqual(m.pc, VA + len(bytes.fromhex(code)))

    def test_pshufhw_f3_shuffles_high_words(self):
        for code in ("f30f70c11b", "66f30f70c11b", "f3660f70c11b"):
            m = machine(code)
            m.step()
            self.assertEqual(struct.unpack("<8H", m.xmm[0]),
                             (1, 2, 3, 4, 8, 7, 6, 5))
            self.assertEqual(m.pc, VA + len(bytes.fromhex(code)))

    def test_pshufd_66_still_shuffles_dwords(self):
        m = machine("660f70c11b",
                    struct.pack("<4I", 0x11111111, 0x22222222,
                                0x33333333, 0x44444444))
        m.step()
        self.assertEqual(struct.unpack("<4I", m.xmm[0]),
                         (0x44444444, 0x33333333, 0x22222222, 0x11111111))


if __name__ == "__main__":
    unittest.main()
