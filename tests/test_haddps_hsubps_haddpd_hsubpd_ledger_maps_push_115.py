#!/usr/bin/env python3
"""HADDPS/HSUBPS/HADDPD/HSUBPD (F2/66 0F 7C/7D) in two #115 ledger tools.

Both interpreters decode the packed sibling SUBPD (66 0F 5C), but the
SSE3 horizontal add/subtract ops fell through to "unlisted opcode".
The low result lanes combine the destination's own adjacent lanes,
the high result lanes combine the source's; EFLAGS are untouched,
an m128 source must be 16-byte aligned, and the bare/F3 forms are
not these instructions.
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


MODULES = [load("ledger_maps_115"), load("ledger_push_115")]
DST_PS = struct.pack("<4f", 1.5, 2.25, -3.0, 0.5)
SRC_PS = struct.pack("<4f", 10.0, -4.0, 7.0, 1.0)
DST_PD = struct.pack("<2d", 1.5, 2.25)
SRC_PD = struct.pack("<2d", 10.0, -4.0)


def run(module, code, dst=DST_PS, src=SRC_PS, mem=False):
    insn = module.decode_one(code + b"\x90" * 16, 0, 0x1000)
    machine = module.Machine(None, [insn])
    machine.xmm[1] = [int.from_bytes(dst[:8], "little"),
                      int.from_bytes(dst[8:], "little")]
    machine.xmm[2] = [int.from_bytes(src[:8], "little"),
                      int.from_bytes(src[8:], "little")]
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = False
    if mem:
        arena = machine.arena(64, strict=False)
        machine.regs[0] = arena.base
        for i in range(0, 16, 8):
            machine.store(arena.base + i, 8,
                          int.from_bytes(src[i:i + 8], "little"))
    machine.do_sse(insn)
    return machine


def xb(machine, idx=1):
    return (machine.xmm[idx][0].to_bytes(8, "little")
            + machine.xmm[idx][1].to_bytes(8, "little"))


class HorizontalAddSubTest(unittest.TestCase):
    def test_sibling_subpd_runs(self):
        for module in MODULES:
            m = run(module, bytes([0x66, 0x0F, 0x5C, 0xCA]),
                    dst=DST_PD, src=SRC_PD)  # subpd xmm1, xmm2
            self.assertEqual(xb(m), struct.pack("<2d", -8.5, 6.25),
                             module.__name__)

    def test_packed_single(self):
        for module in MODULES:
            # f2 0f 7c ca = haddps xmm1, xmm2
            m = run(module, bytes([0xF2, 0x0F, 0x7C, 0xCA]))
            self.assertEqual(xb(m), struct.pack("<4f", 3.75, -2.5, 6.0, 8.0),
                             module.__name__)
            self.assertEqual((m.cf, m.zf, m.sf, m.of, m.pf),
                             (True, True, True, False, False))
            self.assertEqual(xb(m, 2), SRC_PS)  # source intact
            # f2 0f 7d ca = hsubps xmm1, xmm2
            m = run(module, bytes([0xF2, 0x0F, 0x7D, 0xCA]))
            self.assertEqual(xb(m), struct.pack("<4f", -0.75, -3.5, 14.0, 6.0),
                             module.__name__)

    def test_packed_double(self):
        for module in MODULES:
            # 66 0f 7c ca = haddpd xmm1, xmm2
            m = run(module, bytes([0x66, 0x0F, 0x7C, 0xCA]),
                    dst=DST_PD, src=SRC_PD)
            self.assertEqual(xb(m), struct.pack("<2d", 3.75, 6.0),
                             module.__name__)
            # 66 0f 7d ca = hsubpd xmm1, xmm2, signed zeros kept
            m = run(module, bytes([0x66, 0x0F, 0x7D, 0xCA]),
                    dst=struct.pack("<2d", 0.0, -0.0),
                    src=struct.pack("<2d", -0.0, 0.0))
            self.assertEqual(xb(m), struct.pack("<2d", 0.0, -0.0),
                             module.__name__)
            m = run(module, bytes([0x66, 0x0F, 0x7D, 0xCA]),
                    dst=DST_PD, src=SRC_PD)
            self.assertEqual(xb(m), struct.pack("<2d", -0.75, 14.0),
                             module.__name__)

    def test_memory_self_and_rex_r(self):
        for module in MODULES:
            # f2 0f 7c 08 = haddps xmm1, [rax], rax 16-byte aligned
            m = run(module, bytes([0xF2, 0x0F, 0x7C, 0x08]), mem=True)
            self.assertEqual(xb(m), struct.pack("<4f", 3.75, -2.5, 6.0, 8.0),
                             module.__name__)
            with self.assertRaises(Exception):
                run(module, bytes([0xF2, 0x0F, 0x7C, 0x48, 0x01]), mem=True)
            # f2 0f 7c c9 = haddps xmm1, xmm1
            m = run(module, bytes([0xF2, 0x0F, 0x7C, 0xC9]))
            self.assertEqual(xb(m), struct.pack("<4f", 3.75, -2.5, 3.75, -2.5),
                             module.__name__)
            # f2 44 0f 7c ca = haddps xmm9, xmm2 (REX.R); dest starts 0
            m = run(module, bytes([0xF2, 0x44, 0x0F, 0x7C, 0xCA]))
            self.assertEqual(xb(m, 9), struct.pack("<4f", 0.0, 0.0, 6.0, 8.0),
                             module.__name__)
            self.assertEqual(xb(m), DST_PS, module.__name__)

    def test_non_sse_prefixes_refused(self):
        for module in MODULES:
            for opcode in (0x7C, 0x7D):
                for prefix in (b"", b"\xf3"):
                    with self.assertRaises(Exception):
                        run(module, prefix + bytes([0x0F, opcode, 0xCA]))


if __name__ == "__main__":
    unittest.main()
