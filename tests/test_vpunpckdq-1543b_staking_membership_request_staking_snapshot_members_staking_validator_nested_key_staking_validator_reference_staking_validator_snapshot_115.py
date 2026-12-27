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


# vpunpckldq/vpunpckhdq xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpunpckldq": [0x62, 0xF1, 0x6D, 0x0B, 0x62, 0xCB],
         "vpunpckldqz": [0x62, 0xF1, 0x6D, 0x8B, 0x62, 0xCB],
         "vpunpckhdq": [0x62, 0xF1, 0x6D, 0x0B, 0x6A, 0xCB],
         "vpunpckhdqz": [0x62, 0xF1, 0x6D, 0x8B, 0x6A, 0xCB]}


def pack(lanes):
    return sum((v & 0xFFFFFFFF) << (32 * i)
               for i, v in enumerate(lanes))


OLD = pack([0xA0, 0xA1, 0xA2, 0xA3])
SRC1 = pack([0x10, 0x11, 0x12, 0x13])
SRC2 = pack([0x20, 0x21, 0x22, 0x23])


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
                                      2 | (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                # source1 xmm5 in EVEX.vvvv
                row = dec(mod, [0x62, 0xF1, 0x55, 0x0B, 0x62, 0xCB])
                self.assertEqual((row.op, row.cc), ("vpunpckldq", 5 | (3 << 8)))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0x6A, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpunpckhdq", "m", 16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0x62, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpunpckldq", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared (source1
                # above xmm15), wrong pp (none,
                # F3, F2), U=0, wrong mm (0F,
                # 0F3A, none), wrong opcode, W=1
                # (vpunpcklqdq/hqdq), dest above xmm15
                # (R' cleared), source2 above
                # xmm15 (X cleared).
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0x62, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0x62, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0x62, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0x62, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0x62, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0B, 0x62, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0x62, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0B, 0x62, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0x62, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x62, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x62, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0x62, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x63, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0x62, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0x6A, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0x62, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0x62, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors: source1
            # 10,11,12,13 source2 20,21,22,23
            # old a0..a3 (dword lanes low..high).
            with self.subTest(mod=mod.__name__, op="ldq-merge-mask5"):
                m = run(mod, CASES["vpunpckldq"], {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[1], pack([0x10, 0xA1, 0x11, 0xA3]))
            with self.subTest(mod=mod.__name__, op="ldq-zero-mask5"):
                m = run(mod, CASES["vpunpckldqz"], {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[1], pack([0x10, 0, 0x11, 0]))
            with self.subTest(mod=mod.__name__, op="hdq-merge-mask5"):
                m = run(mod, CASES["vpunpckhdq"], {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[1], pack([0x12, 0xA1, 0x13, 0xA3]))
            with self.subTest(mod=mod.__name__, op="hdq-zero-mask5"):
                m = run(mod, CASES["vpunpckhdqz"], {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[1], pack([0x12, 0, 0x13, 0]))
            with self.subTest(mod=mod.__name__, op="ldq-full"):
                m = run(mod, CASES["vpunpckldq"], {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0xF})
                self.assertEqual(m.xmm[1], pack([0x10, 0x20, 0x11, 0x21]))
            with self.subTest(mod=mod.__name__, op="hdq-full"):
                m = run(mod, CASES["vpunpckhdq"], {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0xF})
                self.assertEqual(m.xmm[1], pack([0x12, 0x22, 0x13, 0x23]))
            with self.subTest(mod=mod.__name__, op="ldq-mem-negdisp"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0x62, 0x48, 0xFF],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x0FF0: SRC2}, k={1: 0xF})
                self.assertEqual(m.xmm[1], pack([0x10, 0x20, 0x11, 0x21]))
            with self.subTest(mod=mod.__name__, op="hdq-mem-z-k7"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0x6A, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x1010: SRC2}, k={7: 0x5})
                self.assertEqual(m.xmm[1], pack([0x12, 0, 0x13, 0]))
            with self.subTest(mod=mod.__name__, op="alias-source1"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0x62, 0xD3],
                        {2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[2], pack([0x10, 0x11, 0x11, 0x13]))
            with self.subTest(mod=mod.__name__, op="alias-source2"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0x6A, 0xDB],
                        {2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[3], pack([0x12, 0x21, 0x13, 0x23]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpunpckldq"], {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="mask-zero-z"):
                m = run(mod, CASES["vpunpckhdqz"], {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)

if __name__ == "__main__":
    unittest.main()
