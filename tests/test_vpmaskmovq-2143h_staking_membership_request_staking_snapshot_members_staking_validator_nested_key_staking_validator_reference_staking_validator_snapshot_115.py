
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


def run(mod, raw, xmm, regs=None, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vpmaskmovq xmm1, xmm2, [rax] (load) and [rax], xmm2, xmm1 (store)
LOAD = [0xC4, 0xE2, 0xE9, 0x8C, 0x08]
STORE = [0xC4, 0xE2, 0xE9, 0x8E, 0x08]
MEM = 0x2222222222222222 << 64 | 0x1111111111111111
SENTINEL = 0xAABBCCDDEEFF0011 << 64 | 0x1122334455667788
OLD = 0xBBBBBBBBBBBBBBBB << 64 | 0xAAAAAAAAAAAAAAAA


def pack(lo, hi):
    return lo | hi << 64


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, LOAD)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.width, row.size),
                                 ("vpmaskmovq", ("x", 1),
                                  ("m", 0, None, 1, 0, False),
                                  2, 16, 5))
                row = dec(mod, STORE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.width, row.size),
                                 ("vpmaskmovq",
                                  ("m", 0, None, 1, 0, False),
                                  ("x", 1), 2, 16, 5))
                # vpmaskmovq xmm9, xmm10, [r11+16] load and
                # [r11-16], xmm10, xmm9 store (VEX.R/VEX.B,
                # unscaled disp8 both signs).
                row = dec(mod, [0xC4, 0x42, 0xA9, 0x8C, 0x4B, 0x10])
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 9),
                                  ("m", 11, None, 1, 16, False),
                                  10, 6))
                row = dec(mod, [0xC4, 0x42, 0xA9, 0x8E, 0x4B, 0xF0])
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("m", 11, None, 1, -16, False),
                                  ("x", 9), 10, 6))
                # mod=3 register r/m (native #UD, both
                # directions), L=1 ymm form (not modeled in
                # these xmm-only modules), W=0 vpmaskmovd,
                # pp none/F3/F2, m-mmmm 0F/0F3A/none, opcode
                # 8D, legacy 66 prefix or REX before VEX, and
                # the EVEX form are rejected.
                for raw in ([0xC4, 0xE2, 0xE9, 0x8C, 0xC8],
                            [0xC4, 0xE2, 0xE9, 0x8E, 0xC8],
                            [0xC4, 0xE2, 0xED, 0x8C, 0x08],
                            [0xC4, 0xE2, 0xED, 0x8E, 0x08],
                            [0xC4, 0xE2, 0x69, 0x8C, 0x08],
                            [0xC4, 0xE2, 0x69, 0x8E, 0x08],
                            [0xC4, 0xE2, 0xE8, 0x8C, 0x08],
                            [0xC4, 0xE2, 0xEA, 0x8C, 0x08],
                            [0xC4, 0xE2, 0xEB, 0x8E, 0x08],
                            [0xC4, 0xE1, 0xE9, 0x8C, 0x08],
                            [0xC4, 0xE3, 0xE9, 0x8C, 0x08],
                            [0xC4, 0xE0, 0xE9, 0x8C, 0x08],
                            [0xC4, 0xE2, 0xE9, 0x8D, 0x08],
                            [0x66, 0xC4, 0xE2, 0xE9, 0x8C, 0x08],
                            [0x48, 0xC4, 0xE2, 0xE9, 0x8C, 0x08],
                            [0x62, 0xF2, 0xF1, 0x08, 0x8C, 0x08]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # (mask, load result, store result over OLD);
        # native vectors, dest preset to SENTINEL so a
        # zeroed masked-off load lane is visible.
        vectors = [
            (pack(0xFFFFFFFFFFFFFFFF, 0), 0x1111111111111111,
             pack(0x1111111111111111, 0xBBBBBBBBBBBBBBBB)),
            (pack(0, 0xFFFFFFFFFFFFFFFF),
             0x2222222222222222 << 64,
             pack(0xAAAAAAAAAAAAAAAA, 0x2222222222222222)),
            (pack(0x7FFFFFFFFFFFFFFF, 0x8000000000000000),
             0x2222222222222222 << 64,
             pack(0xAAAAAAAAAAAAAAAA, 0x2222222222222222)),
            (pack(0x8000000000000000, 0x7FFFFFFFFFFFFFFF),
             0x1111111111111111,
             pack(0x1111111111111111, 0xBBBBBBBBBBBBBBBB)),
            (0, 0, OLD),
            (pack(0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF),
             MEM, MEM),
        ]
        for mod in MODS:
            for mask, want_load, want_store in vectors:
                with self.subTest(mod=mod.__name__, mask=hex(mask)):
                    m = run(mod, LOAD, {1: SENTINEL, 2: mask},
                            {0: 0x1000}, {0x1000: MEM})
                    self.assertEqual(m.xmm[1], want_load)
                    m = run(mod, STORE, {1: MEM, 2: mask},
                            {0: 0x1000}, {0x1000: OLD})
                    self.assertEqual(m.memory.read(0x1000, 16),
                                     want_store)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x42, 0xA9, 0x8C, 0x4B, 0x10],
                        {9: SENTINEL,
                         10: pack(0, 0xFFFFFFFFFFFFFFFF)},
                        {11: 0x1000}, {0x1010: MEM})
                self.assertEqual(m.xmm[9], 0x2222222222222222 << 64)
                m = run(mod, [0xC4, 0x42, 0xA9, 0x8E, 0x4B, 0xF0],
                        {9: MEM, 10: pack(0xFFFFFFFFFFFFFFFF, 0)},
                        {11: 0x1000}, {0x0FF0: OLD})
                self.assertEqual(
                    m.memory.read(0x0FF0, 16),
                    pack(0x1111111111111111, 0xBBBBBBBBBBBBBBBB))
            with self.subTest(mod=mod.__name__, op="alias-mask"):
                # Dest aliases mask: vpmaskmovq xmm2, xmm2,
                # [rax] reads the mask before writing dest.
                m = run(mod, [0xC4, 0xE2, 0xE9, 0x8C, 0x10],
                        {2: pack(0xFFFFFFFFFFFFFFFF, 0)},
                        {0: 0x1000}, {0x1000: MEM})
                self.assertEqual(m.xmm[2], 0x1111111111111111)


if __name__ == "__main__":
    unittest.main()
