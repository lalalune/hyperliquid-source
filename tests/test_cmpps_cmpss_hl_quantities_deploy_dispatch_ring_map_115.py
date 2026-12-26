#!/usr/bin/env python3
"""CMPPS/CMPSS (0F C2 / F3 0F C2 ib) in two hl-quantities #115 tools.

Both interpreters decode and execute the packed-double sibling
CMPPD (66 0F C2, predicates 2 and 5), but the single-precision
forms fell through to "undecodable opcode 0xf". CMPPS compares all
four lanes and writes an all-ones/all-zero mask per lane; CMPSS
compares only the low lane and preserves the upper 96 bits of the
destination. All eight imm8[2:0] predicates (EQ/LT/LE/UNORD/NEQ/
NLT/NLE/ORD) are modelled, including NaN and signed-zero lanes;
EFLAGS are untouched.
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


MODULES = [load("hl_quantities_deploy_dispatch_115"),
           load("hl_quantities_ring_map_115")]
NAN = float("nan")
# Lane-wise: 1<2, 3>2, -0.0==0.0, NaN unordered vs 1.0.
DST = struct.pack("<4f", 1.0, 3.0, -0.0, NAN)
SRC = struct.pack("<4f", 2.0, 2.0, 0.0, 1.0)
# Expected masks per predicate 0..7 for DST vs SRC, lane 0 first.
MASKS = {
    0: (0, 0, 1, 0),  # EQ
    1: (1, 0, 0, 0),  # LT
    2: (1, 0, 1, 0),  # LE
    3: (0, 0, 0, 1),  # UNORD
    4: (1, 1, 0, 1),  # NEQ
    5: (0, 1, 1, 1),  # NLT
    6: (0, 1, 0, 1),  # NLE
    7: (1, 1, 1, 0),  # ORD
}


def run(module, code, dst=DST, src=SRC, mem=False):
    insn = module.decode(lambda va, n: code + b"\x90" * 16, 0x1000)
    machine = module.Machine(None)
    machine.xmm[1] = int.from_bytes(dst, "little")
    machine.xmm[2] = int.from_bytes(src, "little")
    machine.xmm[9] = 0
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = False
    if mem:
        machine.regs[0] = module.HEAP_BASE
        machine.memory.put_bytes(module.HEAP_BASE, src)
    machine.step(insn)
    return machine, insn


def lanes(machine, idx=1):
    return struct.unpack("<4I", machine.xmm[idx].to_bytes(16, "little"))


def expected(pred):
    return tuple(0xFFFFFFFF if bit else 0 for bit in MASKS[pred])


class CmpPsSsTest(unittest.TestCase):
    def test_sibling_cmppd_runs(self):
        for module in MODULES:
            dst = struct.pack("<2d", 1.0, 3.0)
            src = struct.pack("<2d", 2.0, 2.0)
            # 66 0f c2 ca 02 = cmplepd xmm1, xmm2
            m, insn = run(module, bytes([0x66, 0x0F, 0xC2, 0xCA, 0x02]),
                          dst=dst, src=src)
            self.assertEqual(insn.op, "cmppd", module.__name__)
            self.assertEqual(m.xmm[1], 0xFFFFFFFFFFFFFFFF,
                             module.__name__)

    def test_cmpps_all_predicates(self):
        for module in MODULES:
            for pred in range(8):
                # 0f c2 ca ib = cmpps xmm1, xmm2, pred
                m, insn = run(module, bytes([0x0F, 0xC2, 0xCA, pred]))
                self.assertEqual((insn.op, insn.size, insn.target),
                                 ("cmpps", 4, pred), module.__name__)
                self.assertEqual(lanes(m), expected(pred),
                                 (module.__name__, pred))
                self.assertEqual(m.xmm[2].to_bytes(16, "little"), SRC)
                self.assertEqual((m.cf, m.zf, m.sf, m.of, m.pf),
                                 (True, True, True, False, False))
            # Upper imm8 bits are ignored: 0xF9 selects LT.
            m, _ = run(module, bytes([0x0F, 0xC2, 0xCA, 0xF9]))
            self.assertEqual(lanes(m), expected(1), module.__name__)
            # Self compare: every lane ordered and equal, NaN lane not.
            m, _ = run(module, bytes([0x0F, 0xC2, 0xC9, 0x00]))
            self.assertEqual(lanes(m), (0xFFFFFFFF,) * 3 + (0,),
                             module.__name__)

    def test_cmpss_low_lane_only(self):
        for module in MODULES:
            for pred in range(8):
                # f3 0f c2 ca ib = cmpss xmm1, xmm2, pred
                m, insn = run(module, bytes([0xF3, 0x0F, 0xC2, 0xCA, pred]))
                self.assertEqual((insn.op, insn.size), ("cmpss", 5),
                                 module.__name__)
                # Low lane from lane 0 (1.0 vs 2.0); upper lanes kept.
                want = (expected(pred)[0],) + struct.unpack(
                    "<3I", DST[4:])
                self.assertEqual(lanes(m), want, (module.__name__, pred))
            # NaN in the low lane: UNORD true, ORD/EQ false.
            dst = struct.pack("<4f", NAN, 3.0, -0.0, 4.0)
            for pred, low in ((3, 0xFFFFFFFF), (7, 0), (0, 0),
                              (4, 0xFFFFFFFF)):
                m, _ = run(module, bytes([0xF3, 0x0F, 0xC2, 0xCA, pred]),
                           dst=dst)
                self.assertEqual(lanes(m)[0], low, (module.__name__, pred))
                self.assertEqual(lanes(m)[1:],
                                 struct.unpack("<3I", dst[4:]))

    def test_memory_and_rex_r(self):
        for module in MODULES:
            # 0f c2 08 01 = cmpltps xmm1, [rax]
            m, _ = run(module, bytes([0x0F, 0xC2, 0x08, 0x01]), mem=True)
            self.assertEqual(lanes(m), expected(1), module.__name__)
            # f3 0f c2 08 03 = cmpunordss xmm1, [rax] (src low = 2.0)
            m, _ = run(module, bytes([0xF3, 0x0F, 0xC2, 0x08, 0x03]),
                       mem=True)
            self.assertEqual(lanes(m)[0], 0, module.__name__)
            self.assertEqual(lanes(m)[1:], struct.unpack("<3I", DST[4:]))
            # 44 0f c2 ca 07 = cmpordps xmm9, xmm2; xmm9 starts zeroed
            # here, so every lane is ordered (0.0 vs SRC).
            m, _ = run(module, bytes([0x44, 0x0F, 0xC2, 0xCA, 0x07]))
            self.assertEqual(lanes(m, 9), (0xFFFFFFFF,) * 4,
                             module.__name__)
            self.assertEqual(lanes(m), struct.unpack("<4I", DST),
                             module.__name__)


if __name__ == "__main__":
    unittest.main()
