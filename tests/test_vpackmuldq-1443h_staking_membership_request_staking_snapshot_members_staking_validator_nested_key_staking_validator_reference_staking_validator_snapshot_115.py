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


# vpacksswb/vpmuldq xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpacksswb": [0x62, 0xF1, 0x6D, 0x0B, 0x63, 0xCB],
         "vpmuldq": [0x62, 0xF2, 0xED, 0x0B, 0x28, 0xCB],
         "vpacksswbz": [0x62, 0xF1, 0x6D, 0x8B, 0x63, 0xCB],
         "vpmuldqz": [0x62, 0xF2, 0xED, 0x8B, 0x28, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


OLD = pack(8, [0xA0 + i for i in range(16)])
SRC1 = pack(16, [0, 127, 128, -129, -128, 1000, -1000, 42])
SRC2 = pack(16, [-1, 1, 255, -255, 32767, -32768, 64, -64])
# Native packed bytes, mask 0xFFFF:
# 00 7f 7f 80 80 7f 80 2a ff 01 7f 80 7f 80 40 c0
# (first source words to bytes 0-7, second
# source words to bytes 8-15, signed saturation).
PACKED = pack(8, [0x00, 0x7F, 0x7F, 0x80, 0x80, 0x7F, 0x80, 0x2A,
                  0xFF, 0x01, 0x7F, 0x80, 0x7F, 0x80, 0x40, 0xC0])
QOLD = pack(64, [0xA0A0A0A0A0A0A0A0, 0xA1A1A1A1A1A1A1A1])
MSRC1 = pack(32, [100000, 111, -100000, 222])
MSRC2 = pack(32, [-200000, 333, 300000, 444])
# Native: even dwords only, 100000*-200000 and
# -100000*300000 as signed qwords; odd dwords
# 111/222 and 333/444 are ignored.
MPROD = pack(64, [-20000000000, -30000000000])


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
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0x63, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpacksswb", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF2, 0xED, 0x09, 0x28, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpmuldq", "m", -16,
                                  2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp,
                # U=0, wrong mm (pack in 0F38,
                # muldq in 0F, 0F3A, none), wrong
                # opcode, wrong W (pack W=1,
                # muldq W=0), dest above xmm15
                # (R' cleared), second source
                # above xmm15 (X cleared).
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0x63, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0x63, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0x63, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0x63, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0x63, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0x63, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0B, 0x63, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0x63, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x63, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0x28, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x63, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0x63, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x62, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x27, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x29, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0x63, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x28, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0x63, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0x63, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x28, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpacksswb-full"):
                m = run(mod, CASES["vpacksswb"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0xFFFF})
                self.assertEqual(m.xmm[1], PACKED)
            with self.subTest(mod=mod.__name__, op="vpacksswb-mask"):
                # Native, mask 0x5A3C merging:
                # a0 a1 7f 80 80 7f a6 a7 a8 01 aa
                # 80 7f ad 40 af.
                m = run(mod, CASES["vpacksswb"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5A3C})
                self.assertEqual(m.xmm[1], pack(8, [
                    0xA0, 0xA1, 0x7F, 0x80, 0x80, 0x7F, 0xA6, 0xA7,
                    0xA8, 0x01, 0xAA, 0x80, 0x7F, 0xAD, 0x40, 0xAF]))
            with self.subTest(mod=mod.__name__, op="vpacksswbz"):
                m = run(mod, CASES["vpacksswbz"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5A3C})
                self.assertEqual(m.xmm[1], pack(8, [
                    0, 0, 0x7F, 0x80, 0x80, 0x7F, 0, 0,
                    0, 0x01, 0, 0x80, 0x7F, 0, 0x40, 0]))
            with self.subTest(mod=mod.__name__, op="vpmuldq-full"):
                m = run(mod, CASES["vpmuldq"], {1: QOLD, 2: MSRC1, 3: MSRC2},
                        k={3: 0x3})
                self.assertEqual(m.xmm[1], MPROD)
            with self.subTest(mod=mod.__name__, op="vpmuldq-mask"):
                m = run(mod, CASES["vpmuldq"], {1: QOLD, 2: MSRC1, 3: MSRC2},
                        k={3: 0x2})
                self.assertEqual(m.xmm[1], pack(64, [
                    0xA0A0A0A0A0A0A0A0, -30000000000]))
            with self.subTest(mod=mod.__name__, op="vpmuldqz"):
                m = run(mod, CASES["vpmuldqz"], {1: QOLD, 2: MSRC1, 3: MSRC2},
                        k={3: 0x2})
                self.assertEqual(m.xmm[1], pack(64, [0, -30000000000]))
            with self.subTest(mod=mod.__name__, op="vpmuldq-edge"):
                # Native: INT_MIN * -1 in both
                # even lanes gives 0x80000000.
                m = run(mod, CASES["vpmuldq"],
                        {1: QOLD,
                         2: pack(32, [-2147483648, 0, -1, 0]),
                         3: pack(32, [-1, 0, -2147483648, 0])},
                        k={3: 0x3})
                self.assertEqual(m.xmm[1],
                                 pack(64, [0x80000000, 0x80000000]))
            with self.subTest(mod=mod.__name__, op="mask-width"):
                # Pack uses byte mask bits 0-15;
                # muldq only qword bits 0-1, so
                # 0xC selects no muldq lane
                # (native) but pack bytes 2-3.
                m = run(mod, CASES["vpmuldq"], {1: QOLD, 2: MSRC1, 3: MSRC2},
                        k={3: 0xC})
                self.assertEqual(m.xmm[1], QOLD)
                m = run(mod, CASES["vpacksswb"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0xC})
                self.assertEqual(m.xmm[1], pack(8, [
                    0xA0, 0xA1, 0x7F, 0x80] +
                    [0xA0 + i for i in range(4, 16)]))
            with self.subTest(mod=mod.__name__, op="mem-pack-z-k7"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0x63, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x1010: SRC2},
                        k={7: 0xFFFF})
                self.assertEqual(m.xmm[1], PACKED)
            with self.subTest(mod=mod.__name__, op="mem-muldq-negdisp"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x09, 0x28, 0x48, 0xFF],
                        {1: QOLD, 2: MSRC1}, {0: 0x1000}, {0x0FF0: MSRC2},
                        k={1: 0x3})
                self.assertEqual(m.xmm[1], MPROD)
            with self.subTest(mod=mod.__name__, op="alias-second"):
                # Dest xmm3 equals second source.
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0x63, 0xDB],
                        {2: SRC1, 3: SRC2}, k={3: 0xFFFF})
                self.assertEqual(m.xmm[3], PACKED)
            with self.subTest(mod=mod.__name__, op="alias-first"):
                # Dest xmm2 equals first source.
                m = run(mod, [0x62, 0xF2, 0xED, 0x0B, 0x28, 0xD3],
                        {2: MSRC1, 3: MSRC2}, k={3: 0x3})
                self.assertEqual(m.xmm[2], MPROD)
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpacksswb"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
                m = run(mod, CASES["vpmuldqz"], {1: QOLD, 2: MSRC1, 3: MSRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
