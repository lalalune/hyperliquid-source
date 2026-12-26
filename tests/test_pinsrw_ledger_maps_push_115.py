#!/usr/bin/env python3
"""PINSRW (66 0F C4 ib) in two #115 ledger tools.

Both interpreters decode the packed siblings PMOVMSKB/PSHUFD, but
PINSRW fell through to "unlisted opcode 0f c4".  Only the low word of
the r32/m16 source is inserted, at lane imm8 & 7; the other seven
lanes and EFLAGS are untouched, and bare/F2/F3 forms are not SSE.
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


MODULES = [load("ledger_maps_115"), load("ledger_push_115")]
LANES = [0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666, 0x7777, 0x8888]


def lanes_bytes(lanes):
    return b"".join(x.to_bytes(2, "little") for x in lanes)


def run(module, code, mem_word=None):
    insn = module.decode_one(code + b"\x90" * 16, 0, 0x1000)
    machine = module.Machine(None, [insn])
    raw = lanes_bytes(LANES)
    machine.xmm[1] = [int.from_bytes(raw[:8], "little"),
                      int.from_bytes(raw[8:], "little")]
    machine.regs[0] = 0xDEADBEEF  # eax: only 0xbeef may be inserted
    machine.regs[8] = 0x1234ABCD  # r8d
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = False
    if mem_word is not None:
        arena = machine.arena(64, strict=False)
        machine.regs[0] = arena.base
        machine.store(arena.base + 1, 2, mem_word)  # unaligned m16
    machine.do_sse(insn)
    return machine


def xmm_lanes(machine, idx=1):
    raw = (machine.xmm[idx][0].to_bytes(8, "little")
           + machine.xmm[idx][1].to_bytes(8, "little"))
    return [int.from_bytes(raw[i:i + 2], "little") for i in range(0, 16, 2)]


class PinsrwTest(unittest.TestCase):
    def test_sibling_pmovmskb_runs(self):
        for module in MODULES:
            # 66 0f d7 c2 = pmovmskb eax, xmm2
            m = run(module, bytes([0x66, 0x0F, 0xD7, 0xC2]))
            self.assertEqual(m.regs[0], 0)

    def test_register_form_and_imm_mask(self):
        for module in MODULES:
            # 66 0f c4 c8 0b = pinsrw xmm1, eax, 0x0b (lane 3)
            m = run(module, bytes([0x66, 0x0F, 0xC4, 0xC8, 0x0B]))
            want = LANES[:3] + [0xBEEF] + LANES[4:]
            self.assertEqual(xmm_lanes(m), want)
            self.assertEqual((m.cf, m.zf, m.sf, m.of, m.pf),
                             (True, True, True, False, False))

    def test_memory_form_unaligned(self):
        for module in MODULES:
            # 66 0f c4 48 01 06 = pinsrw xmm1, [rax+1], 6
            m = run(module, bytes([0x66, 0x0F, 0xC4, 0x48, 0x01, 0x06]),
                    mem_word=0xCAFE)
            want = LANES[:6] + [0xCAFE] + LANES[7:]
            self.assertEqual(xmm_lanes(m), want)

    def test_rex_r_and_b(self):
        for module in MODULES:
            # 66 44 0f c4 c8 00 = pinsrw xmm9, eax, 0
            m = run(module, bytes([0x66, 0x44, 0x0F, 0xC4, 0xC8, 0x00]))
            self.assertEqual(xmm_lanes(m, 9)[0], 0xBEEF)
            self.assertEqual(xmm_lanes(m), LANES)
            # 66 41 0f c4 c8 01 = pinsrw xmm1, r8d, 1
            m = run(module, bytes([0x66, 0x41, 0x0F, 0xC4, 0xC8, 0x01]))
            want = [LANES[0], 0xABCD] + LANES[2:]
            self.assertEqual(xmm_lanes(m), want)

    def test_non_sse_prefixes_refused(self):
        for module in MODULES:
            for code in (bytes([0x0F, 0xC4, 0xC8, 0x00]),
                         bytes([0xF2, 0x0F, 0xC4, 0xC8, 0x00]),
                         bytes([0xF3, 0x0F, 0xC4, 0xC8, 0x00])):
                with self.assertRaises(Exception):
                    run(module, code)


if __name__ == "__main__":
    unittest.main()
