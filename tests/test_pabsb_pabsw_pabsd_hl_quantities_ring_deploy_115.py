#!/usr/bin/env python3
"""PABSB/PABSW/PABSD (66 0F38 1C/1D/1E) in two #115 hl-quantities tools.

Both interpreters decode the 0F38 sibling CRC32, but the SSSE3 packed
absolute-value forms fell through to "undecodable 0f38 opcode".  The
most-negative lane keeps its bit pattern (abs(-128) == 128), EFLAGS
are untouched, and bare/F2/F3 forms are not the SSE form.
"""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("hl_quantities_ring_map_115"),
           load("hl_quantities_deploy_dispatch_115")]
SRC = bytes([0x80, 0xFF, 0x7F, 0x01, 0x00, 0xFE, 0x40, 0xC0,
             0x80, 0x00, 0xFF, 0xFF, 0x01, 0x80, 0x00, 0x00])


def expected(size):
    out = bytearray()
    for at in range(0, 16, size):
        lane = int.from_bytes(SRC[at:at + size], "little", signed=True)
        out += (abs(lane) & ((1 << (8 * size)) - 1)).to_bytes(size, "little")
    return int.from_bytes(out, "little")


def run(module, code, mem=False):
    machine = module.Machine(None)
    machine.xmm[1] = (1 << 128) - 1
    machine.xmm[2] = int.from_bytes(SRC, "little")
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = False
    if mem:
        machine.regs[0] = module.HEAP_BASE  # rax
        machine.memory.put_bytes(module.HEAP_BASE, SRC)
    insn = module.decode(lambda va, count: code + b"\x90" * 16, 0x1000)
    machine.step(insn)
    return machine


class PabsTest(unittest.TestCase):
    def test_register_forms(self):
        for module in MODULES:
            for opcode, size in ((0x1C, 1), (0x1D, 2), (0x1E, 4)):
                # 66 0f 38 1c/1d/1e ca = pabsb/pabsw/pabsd xmm1, xmm2
                m = run(module, bytes([0x66, 0x0F, 0x38, opcode, 0xCA]))
                self.assertEqual(m.xmm[1], expected(size))
                self.assertEqual((m.cf, m.zf, m.sf, m.of, m.pf),
                                 (True, True, True, False, False))

    def test_memory_form(self):
        for module in MODULES:
            # 66 0f 38 1e 08 = pabsd xmm1, [rax]
            m = run(module, bytes([0x66, 0x0F, 0x38, 0x1E, 0x08]), mem=True)
            self.assertEqual(m.xmm[1], expected(4))

    def test_self_and_rex(self):
        for module in MODULES:
            # 66 0f 38 1c c9 = pabsb xmm1, xmm1 (source is dest value)
            m = run(module, bytes([0x66, 0x0F, 0x38, 0x1C, 0xC9]))
            self.assertEqual(m.xmm[1], int.from_bytes(b"\x01" * 16, "little"))
            # 66 44 0f 38 1c ca = pabsb xmm9, xmm2 (REX.R)
            m = run(module, bytes([0x66, 0x44, 0x0F, 0x38, 0x1C, 0xCA]))
            self.assertEqual(m.xmm[9], expected(1))

    def test_non_sse_prefixes_refused(self):
        for module in MODULES:
            for code in (bytes([0x0F, 0x38, 0x1C, 0xCA]),
                         bytes([0xF2, 0x0F, 0x38, 0x1D, 0xCA]),
                         bytes([0xF3, 0x0F, 0x38, 0x1E, 0xCA])):
                with self.assertRaises(Exception):
                    run(module, code)


if __name__ == "__main__":
    unittest.main()
