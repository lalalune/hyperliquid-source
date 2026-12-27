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


# vpternlogd/vpternlogq xmm1{k3}, xmm2, xmm3, 0x96 and {z} forms
CASES = {"vpternlogd": [0x62, 0xF3, 0x6D, 0x0B, 0x25, 0xCB, 0x96],
         "vpternlogq": [0x62, 0xF3, 0xED, 0x0B, 0x25, 0xCB, 0x96],
         "vpternlogdz": [0x62, 0xF3, 0x6D, 0x8B, 0x25, 0xCB, 0x96],
         "vpternlogqz": [0x62, 0xF3, 0xED, 0x8B, 0x25, 0xCB, 0x96]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


OLD = pack(32, [0xA0A0A0A0, 0xA1A1A1A1, 0xA2A2A2A2, 0xA3A3A3A3])
SRC2 = pack(32, [0x0F0F0F0F, 0xCCCCCCCC, 0x33333333, 0xF0F0F0F0])
SRC3 = pack(32, [0xFF00FF00, 0xF0F0F0F0, 0x55555555, 0xCCCCCCCC])
# imm8 0x96 (xor of the three inputs, dest
# is the first input), mask 0x5, native:
# 50af50af a1a1a1a1 c4c4c4c4 a3a3a3a3.
QOLD = pack(64, [0xA0A0A0A0A0A0A0A0, 0xA1A1A1A1A1A1A1A1])
QSRC2 = pack(64, [0x0F0F0F0F0F0F0F0F, 0xF0F0F0F0F0F0F0F0])
QSRC3 = pack(64, [0xFF00FF00FF00FF00, 0xCCCCCCCCCCCCCCCC])
# imm8 0x96, mask 0x2, native:
# a0a0a0a0a0a0a0a0 9d9d9d9d9d9d9d9d.


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name.rstrip("z"))
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3),
                                      2 | (3 << 8) | z | (0x96 << 20)))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF3, 0xED, 0x8F, 0x25, 0x48, 0x01, 0x08])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpternlogq", "m", 16,
                                  2 | (7 << 8) | (1 << 16) | (0x08 << 20)))
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x09, 0x25, 0x48, 0xFF, 0x96])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpternlogd", "m", -16,
                                  2 | (1 << 8) | (0x96 << 20)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp,
                # U=0, wrong mm (0F, 0F38, none),
                # wrong opcode, dest above xmm15
                # (R' cleared), third source above
                # xmm15 (X cleared).
                for raw in ([0x62, 0xF3, 0x6D, 0x08, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x2B, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x4B, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x1B, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x03, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6E, 0x0B, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x69, 0x0B, 0x25, 0xCB, 0x96],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x25, 0xCB, 0x96],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x25, 0xCB, 0x96],
                            [0x62, 0xF0, 0x6D, 0x0B, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x24, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x26, 0xCB, 0x96],
                            [0x62, 0xE3, 0x6D, 0x0B, 0x25, 0xCB, 0x96],
                            [0x62, 0xB3, 0x6D, 0x0B, 0x25, 0xCB, 0x96]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpternlogd"):
                m = run(mod, CASES["vpternlogd"], {1: OLD, 2: SRC2, 3: SRC3},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [
                    0x50AF50AF, 0xA1A1A1A1, 0xC4C4C4C4, 0xA3A3A3A3]))
            with self.subTest(mod=mod.__name__, op="vpternlogdz"):
                m = run(mod, CASES["vpternlogdz"], {1: OLD, 2: SRC2, 3: SRC3},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [
                    0x50AF50AF, 0, 0xC4C4C4C4, 0]))
            with self.subTest(mod=mod.__name__, op="vpternlogq"):
                m = run(mod, CASES["vpternlogq"], {1: QOLD, 2: QSRC2, 3: QSRC3},
                        k={3: 0x2})
                self.assertEqual(m.xmm[1], pack(64, [
                    0xA0A0A0A0A0A0A0A0, 0x9D9D9D9D9D9D9D9D]))
            with self.subTest(mod=mod.__name__, op="vpternlogqz"):
                m = run(mod, CASES["vpternlogqz"], {1: QOLD, 2: QSRC2, 3: QSRC3},
                        k={3: 0x2})
                self.assertEqual(m.xmm[1], pack(64, [
                    0, 0x9D9D9D9D9D9D9D9D]))
            with self.subTest(mod=mod.__name__, op="lut-order"):
                # imm8 0x08 sets only index 011
                # (dest=0, second=1, third=1), so
                # with second=third=all-ones the
                # result is the complement of the
                # old dest; native-verified.  This
                # pins dest as the first LUT input.
                m = run(mod, [0x62, 0xF3, 0x6D, 0x0B, 0x25, 0xCB, 0x08],
                        {1: pack(32, [0, 0xFFFFFFFF, 0, 0xFFFFFFFF]),
                         2: (1 << 128) - 1, 3: (1 << 128) - 1},
                        k={3: 0xF})
                self.assertEqual(m.xmm[1], pack(32, [
                    0xFFFFFFFF, 0, 0xFFFFFFFF, 0]))
            with self.subTest(mod=mod.__name__, op="lut-const"):
                # imm8 0xFF forces all-ones, 0x00
                # forces zero in active lanes.
                m = run(mod, [0x62, 0xF3, 0x6D, 0x0B, 0x25, 0xCB, 0xFF],
                        {1: OLD, 2: SRC2, 3: SRC3}, k={3: 0xA})
                self.assertEqual(m.xmm[1], pack(32, [
                    0xA0A0A0A0, 0xFFFFFFFF, 0xA2A2A2A2, 0xFFFFFFFF]))
                m = run(mod, [0x62, 0xF3, 0xED, 0x8B, 0x25, 0xCB, 0x00],
                        {1: QOLD, 2: QSRC2, 3: QSRC3}, k={3: 0x1})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="mask-width"):
                # Dword lanes use mask bits 0-3;
                # qword lanes only bits 0-1, so
                # 0xC selects no qword lane.
                m = run(mod, CASES["vpternlogd"], {1: OLD, 2: SRC2, 3: SRC3},
                        k={3: 0xC})
                self.assertEqual(m.xmm[1], pack(32, [
                    0xA0A0A0A0, 0xA1A1A1A1, 0xC4C4C4C4,
                    OLD >> 96 ^ SRC2 >> 96 ^ SRC3 >> 96]))
                m = run(mod, CASES["vpternlogq"], {1: QOLD, 2: QSRC2, 3: QSRC3},
                        k={3: 0xC})
                self.assertEqual(m.xmm[1], QOLD)
            with self.subTest(mod=mod.__name__, op="mem-q-z-k7"):
                m = run(mod, [0x62, 0xF3, 0xED, 0x8F, 0x25, 0x48, 0x01, 0x96],
                        {1: QOLD, 2: QSRC2}, {0: 0x1000}, {0x1010: QSRC3},
                        k={7: 0x2})
                self.assertEqual(m.xmm[1], pack(64, [
                    0, 0x9D9D9D9D9D9D9D9D]))
            with self.subTest(mod=mod.__name__, op="mem-d-negdisp"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x09, 0x25, 0x48, 0xFF, 0x96],
                        {1: OLD, 2: SRC2}, {0: 0x1000}, {0x0FF0: SRC3},
                        k={1: 0xF})
                self.assertEqual(m.xmm[1], pack(32, [
                    0x50AF50AF, OLD >> 32 & 0xFFFFFFFF ^ SRC2 >> 32 & 0xFFFFFFFF ^ SRC3 >> 32 & 0xFFFFFFFF,
                    0xC4C4C4C4, OLD >> 96 ^ SRC2 >> 96 ^ SRC3 >> 96]))
            with self.subTest(mod=mod.__name__, op="alias-third"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x0B, 0x25, 0xDB, 0x96],
                        {2: SRC2, 3: SRC3}, k={3: 0xF})
                self.assertEqual(m.xmm[3], pack(32, [
                    SRC3 & 0xFFFFFFFF ^ SRC2 & 0xFFFFFFFF ^ SRC3 & 0xFFFFFFFF,
                    SRC3 >> 32 & 0xFFFFFFFF ^ SRC2 >> 32 & 0xFFFFFFFF ^ SRC3 >> 32 & 0xFFFFFFFF,
                    SRC3 >> 64 & 0xFFFFFFFF ^ SRC2 >> 64 & 0xFFFFFFFF ^ SRC3 >> 64 & 0xFFFFFFFF,
                    SRC3 >> 96 ^ SRC2 >> 96 ^ SRC3 >> 96]))
            with self.subTest(mod=mod.__name__, op="alias-second"):
                # Dest xmm2: old dest is both the
                # first input and the second
                # source, so 0x96 reduces to the
                # third source in active lanes.
                m = run(mod, [0x62, 0xF3, 0x6D, 0x0B, 0x25, 0xD3, 0x96],
                        {2: SRC2, 3: SRC3}, k={3: 0x5})
                self.assertEqual(m.xmm[2], pack(32, [
                    0xFF00FF00, 0xCCCCCCCC, 0x55555555, 0xF0F0F0F0]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpternlogd"], {1: OLD, 2: SRC2, 3: SRC3},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)


if __name__ == "__main__":
    unittest.main()
