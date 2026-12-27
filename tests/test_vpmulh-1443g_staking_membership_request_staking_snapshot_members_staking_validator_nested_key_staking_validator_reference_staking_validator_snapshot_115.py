import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402

MODS = (staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115,)

class FakeMemory:
    def __init__(self):
        self.mem = {}
    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0)
                                    for i in range(count)), "little")
    def bytes_at(self, addr, count):
        return bytes(self.mem.get(addr + i, 0) for i in range(count))


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (k or {}).items():
        machine.k[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vpmulhuw xmm1{k3}, xmm2, xmm3 (EVEX.128.66.0F
# E4 /r W=0, mm=01) and vpmulhrsw xmm1{k3},
# xmm2, xmm3 (EVEX.128.66.0F38 0B /r W=0,
# mm=10), plus {z} forms.
SPECS = {"vpmulhuw": (0xF1, 0xE4), "vpmulhrsw": (0xF2, 0x0B)}
CASES = {}
for _op, (_b1, _opc) in SPECS.items():
    CASES[_op] = [0x62, _b1, 0x6D, 0x0B, _opc, 0xCB]
    CASES[_op + "z"] = [0x62, _b1, 0x6D, 0x8B, _opc, 0xCB]


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


# Native-verified vectors (AVX512BW/VL
# execution).  Old dest a000..a007, mask 0xa5
# (8 word lanes, bits 0-7).  vpmulhuw: high 16
# bits of unsigned products (ffff*ffff=fffe...,
# 8000*8000 high 4000, 1234*5678 high 0626).
# vpmulhrsw: signed rounding ((prod>>14)+1)>>1
# ((-1)*(-1)=1 gives 0, -32768*-32768 wraps to
# 8000, 1*-32768 gives ffff, c000*4000 signed
# -16384*16384 gives e000).
OLD = pack(16, [0xA000 + i for i in range(8)])
SRC1 = pack(16, [0xFFFF, 0x8000, 0x1234, 0x7FFF,
                 0x8000, 0x4000, 0x0001, 0xC000])
SRC2 = pack(16, [0xFFFF, 0x8000, 0x5678, 0x7FFF,
                 0x7FFF, 0x4000, 0x8000, 0x4000])
ALL = {"vpmulhuw": pack(16, [0xFFFE, 0x4000, 0x0626, 0x3FFF,
                             0x3FFF, 0x1000, 0x0000, 0x3000]),
       "vpmulhrsw": pack(16, [0x0000, 0x8000, 0x0C4C, 0x7FFE,
                              0x8001, 0x2000, 0xFFFF, 0xE000])}
MERGE = {op: pack(16, [(ALL[op] >> (16 * i)) & 0xFFFF
                       if (0xA5 >> i) & 1 else 0xA000 + i
                       for i in range(8)]) for op in SPECS}
ZERO = {op: pack(16, [(ALL[op] >> (16 * i)) & 0xFFFF
                      if (0xA5 >> i) & 1 else 0
                      for i in range(8)]) for op in SPECS}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                op = name.rstrip("z")
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3),
                                      2 | (3 << 8) | z))
            for op, (b1, opc) in SPECS.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, [0x62, b1, 0x6D, 0x8F, opc, 0x48, 0x01])
                    self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                     (op, "m", 16, 2 | (7 << 8) | (1 << 16)))
                    row = dec(mod, [0x62, b1, 0x6D, 0x09, opc, 0x48, 0xFF])
                    self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                     (op, "m", -16, 2 | (1 << 8)))
                    # aaa=0 unmasked, 256-bit, 512-bit,
                    # broadcast, V' cleared, wrong pp,
                    # U=0, W=1, cross mm/opcode pair,
                    # dest above xmm15 (R' cleared),
                    # second source above xmm15 (X
                    # cleared).
                    cross = b1 ^ 0x03
                    for raw in ([0x62, b1, 0x6D, 0x08, opc, 0xCB],
                                [0x62, b1, 0x6D, 0x2B, opc, 0xCB],
                                [0x62, b1, 0x6D, 0x4B, opc, 0xCB],
                                [0x62, b1, 0x6D, 0x1B, opc, 0xCB],
                                [0x62, b1, 0x6D, 0x03, opc, 0xCB],
                                [0x62, b1, 0x6E, 0x0B, opc, 0xCB],
                                [0x62, b1, 0x69, 0x0B, opc, 0xCB],
                                [0x62, b1, 0xED, 0x0B, opc, 0xCB],
                                [0x62, cross, 0x6D, 0x0B, opc, 0xCB],
                                [0x62, b1 & 0xEF, 0x6D, 0x0B, opc, 0xCB],
                                [0x62, b1 & 0xBF, 0x6D, 0x0B, opc, 0xCB]):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for op, (b1, opc) in SPECS.items():
                with self.subTest(mod=mod.__name__, op=op + "-merge"):
                    m = run(mod, CASES[op], {1: OLD, 2: SRC1, 3: SRC2},
                            k={3: 0xA5})
                    self.assertEqual(m.xmm[1], MERGE[op])
                with self.subTest(mod=mod.__name__, op=op + "-zero-highmask"):
                    m = run(mod, CASES[op + "z"],
                            {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0xFFA5})
                    self.assertEqual(m.xmm[1], ZERO[op])
                with self.subTest(mod=mod.__name__, op=op + "-mem-z-k7"):
                    m = run(mod, [0x62, b1, 0x6D, 0x8F, opc, 0x48, 0x01],
                            {1: OLD, 2: SRC1}, {0: 0x1000},
                            {0x1010: SRC2}, k={7: 0xA5})
                    self.assertEqual(m.xmm[1], ZERO[op])
                with self.subTest(mod=mod.__name__, op=op + "-mem-negdisp"):
                    m = run(mod, [0x62, b1, 0x6D, 0x09, opc, 0x48, 0xFF],
                            {1: OLD, 2: SRC1}, {0: 0x1000},
                            {0x0FF0: SRC2}, k={1: 0xFF})
                    self.assertEqual(m.xmm[1], ALL[op])
                with self.subTest(mod=mod.__name__, op=op + "-alias-second"):
                    m = run(mod, [0x62, b1, 0x6D, 0x0B, opc, 0xDB],
                            {2: SRC1, 3: SRC2}, k={3: 0xA5})
                    exp = pack(16, [(SRC2 >> (16 * i)) & 0xFFFF
                                    if not (0xA5 >> i) & 1
                                    else (MERGE[op] >> (16 * i)) & 0xFFFF
                                    for i in range(8)])
                    self.assertEqual(m.xmm[3], exp)
                with self.subTest(mod=mod.__name__, op=op + "-alias-first"):
                    m = run(mod, [0x62, b1, 0x6D, 0x0B, opc, 0xD3],
                            {2: SRC1, 3: SRC2}, k={3: 0xA5})
                    exp = pack(16, [(SRC1 >> (16 * i)) & 0xFFFF
                                    if not (0xA5 >> i) & 1
                                    else (MERGE[op] >> (16 * i)) & 0xFFFF
                                    for i in range(8)])
                    self.assertEqual(m.xmm[2], exp)
                with self.subTest(mod=mod.__name__, op=op + "-mask-zero"):
                    m = run(mod, CASES[op], {1: OLD, 2: SRC1, 3: SRC2},
                            k={3: 0})
                    self.assertEqual(m.xmm[1], OLD)
                    m = run(mod, CASES[op + "z"],
                            {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0})
                    self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
