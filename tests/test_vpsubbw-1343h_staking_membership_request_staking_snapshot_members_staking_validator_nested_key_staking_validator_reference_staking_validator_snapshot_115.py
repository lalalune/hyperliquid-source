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


# vpsubb/vpsubw xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpsubb": [0x62, 0xF1, 0x6D, 0x0B, 0xF8, 0xCB],
         "vpsubw": [0x62, 0xF1, 0x6D, 0x0B, 0xF9, 0xCB],
         "vpsubbz": [0x62, 0xF1, 0x6D, 0x8B, 0xF8, 0xCB],
         "vpsubwz": [0x62, 0xF1, 0x6D, 0x8B, 0xF9, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


OLD = pack(8, list(range(0xA0, 0xB0)))
# Byte lanes: wrapping differences are
# F0 FF 7F FE 00 FF FF 00 00 00 00 00
# 00 00 00 FF (native-verified).
SRC1 = pack(8, [0x10, 0x00, 0x80, 0xFF, 0x05, 0x7F, 0x01, 0x02,
                0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A])
SRC2 = pack(8, [0x20, 0x01, 0x01, 0x01, 0x05, 0x80, 0x02, 0x02,
                0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0B])
WOLD = pack(16, list(range(0xA0, 0xA8)))
# Word differences: FFF0 FFFF 7FFF FFFE
# 0000 FFFF FFFF FFFF (native-verified).
WSRC1 = pack(16, [0x0010, 0x0000, 0x8000, 0xFFFF,
                  0x0005, 0x7FFF, 0x0001, 0x1234])
WSRC2 = pack(16, [0x0020, 0x0001, 0x0001, 0x0001,
                  0x0005, 0x8000, 0x0002, 0x1235])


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
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xF8, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsubb", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0xF9, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsubw", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp,
                # U=0, W=1, wrong mm (0F38, 0F3A,
                # none), wrong opcode (incl. FA),
                # dest above xmm15 (R' cleared),
                # second source above xmm15
                # (X cleared).
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xF8, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0xF8, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0xF8, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0xF8, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0xF8, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0xF8, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0B, 0xF8, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0xF8, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xF8, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xF9, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xF8, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0xF8, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0xF8, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFA, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0xF8, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0xF8, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpsubb"):
                m = run(mod, CASES["vpsubb"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x8005})
                self.assertEqual(m.xmm[1], pack(8, [
                    0xF0, 0xA1, 0x7F, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
                    0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xFF]))
            with self.subTest(mod=mod.__name__, op="vpsubbz"):
                m = run(mod, CASES["vpsubbz"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x8005})
                self.assertEqual(m.xmm[1], pack(8, [
                    0xF0, 0, 0x7F, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0xFF]))
            with self.subTest(mod=mod.__name__, op="vpsubw"):
                m = run(mod, CASES["vpsubw"], {1: WOLD, 2: WSRC1, 3: WSRC2},
                        k={3: 0x85})
                self.assertEqual(m.xmm[1], pack(16, [
                    0xFFF0, 0xA1, 0x7FFF, 0xA3,
                    0xA4, 0xA5, 0xA6, 0xFFFF]))
            with self.subTest(mod=mod.__name__, op="vpsubwz"):
                m = run(mod, CASES["vpsubwz"], {1: WOLD, 2: WSRC1, 3: WSRC2},
                        k={3: 0x85})
                self.assertEqual(m.xmm[1], pack(16, [
                    0xFFF0, 0, 0x7FFF, 0, 0, 0, 0, 0xFFFF]))
            with self.subTest(mod=mod.__name__, op="mask-width"):
                # Byte lanes use mask bits 0-15;
                # word lanes only bits 0-7, so
                # 0xFF00 selects no word lane.
                m = run(mod, CASES["vpsubb"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0xFF00})
                self.assertEqual(m.xmm[1], pack(8, [
                    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
                    0, 0, 0, 0, 0, 0, 0, 0xFF]))
                m = run(mod, CASES["vpsubw"], {1: WOLD, 2: WSRC1, 3: WSRC2},
                        k={3: 0xFF00})
                self.assertEqual(m.xmm[1], WOLD)
            with self.subTest(mod=mod.__name__, op="mem-b-z-k7"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xF8, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x1010: SRC2},
                        k={7: 0x8005})
                self.assertEqual(m.xmm[1], pack(8, [
                    0xF0, 0, 0x7F, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0xFF]))
            with self.subTest(mod=mod.__name__, op="mem-w-negdisp"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0xF9, 0x48, 0xFF],
                        {1: WOLD, 2: WSRC1}, {0: 0x1000}, {0x0FF0: WSRC2},
                        k={1: 0xFF})
                self.assertEqual(m.xmm[1], pack(16, [
                    0xFFF0, 0xFFFF, 0x7FFF, 0xFFFE,
                    0, 0xFFFF, 0xFFFF, 0xFFFF]))
            with self.subTest(mod=mod.__name__, op="alias-second"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xF8, 0xDB],
                        {2: SRC1, 3: SRC2}, k={3: 0x8005})
                self.assertEqual(m.xmm[3], pack(8, [
                    0xF0, 0x01, 0x7F, 0x01, 0x05, 0x80, 0x02, 0x02,
                    0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0xFF]))
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xF8, 0xD3],
                        {2: SRC1, 3: SRC2}, k={3: 0x8005})
                self.assertEqual(m.xmm[2], pack(8, [
                    0xF0, 0x00, 0x7F, 0xFF, 0x05, 0x7F, 0x01, 0x02,
                    0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0xFF]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpsubb"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)


if __name__ == "__main__":
    unittest.main()
