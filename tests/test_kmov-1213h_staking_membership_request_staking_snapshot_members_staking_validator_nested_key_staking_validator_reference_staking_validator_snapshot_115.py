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


def run(mod, raw, xmm=None, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in (xmm or {}).items():
        machine.xmm[index] = value
    for index, value in (k or {}).items():
        machine.k[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# Assembler-verified encodings (Intel syntax in comments).
GPR_TO_K = {"kmovw": [0xC5, 0xF8, 0x92, 0xC8],   # kmovw k1, eax
            "kmovb": [0xC5, 0xF9, 0x92, 0xD0],   # kmovb k2, eax
            "kmovd": [0xC5, 0xFB, 0x92, 0xD8],   # kmovd k3, eax
            "kmovq": [0xC4, 0xE1, 0xFB, 0x92, 0xE0]}  # kmovq k4, rax
K_TO_GPR = {"kmovw": [0xC5, 0xF8, 0x93, 0xC1],   # kmovw eax, k1
            "kmovb": [0xC5, 0xF9, 0x93, 0xC2],   # kmovb eax, k2
            "kmovd": [0xC5, 0xFB, 0x93, 0xC3],   # kmovd eax, k3
            "kmovq": [0xC4, 0xE1, 0xFB, 0x93, 0xC4]}  # kmovq rax, k4
MEM_TO_K = {"kmovw": [0xC5, 0xF8, 0x90, 0x08],        # kmovw k1, [rax]
            "kmovb": [0xC5, 0xF9, 0x90, 0x50, 0x08],  # kmovb k2, [rax+8]
            "kmovd": [0xC4, 0xE1, 0xF9, 0x90, 0x18],  # kmovd k3, [rax]
            "kmovq": [0xC4, 0xE1, 0xF8, 0x90, 0x20]}  # kmovq k4, [rax]
K_TO_MEM = {"kmovw": [0xC5, 0xF8, 0x91, 0x08],
            "kmovb": [0xC5, 0xF9, 0x91, 0x50, 0x08],
            "kmovd": [0xC4, 0xE1, 0xF9, 0x91, 0x18],
            "kmovq": [0xC4, 0xE1, 0xF8, 0x91, 0x20]}
K_TO_K = {"kmovw": [0xC5, 0xF8, 0x90, 0xCA],   # kmovw k1, k2
          "kmovb": [0xC5, 0xF9, 0x90, 0xCA],
          "kmovd": [0xC4, 0xE1, 0xF9, 0x90, 0xCA],
          "kmovq": [0xC4, 0xE1, 0xF8, 0x90, 0xCA]}
KIDX = {"kmovw": 1, "kmovb": 2, "kmovd": 3, "kmovq": 4}
BITS = {"kmovb": 8, "kmovw": 16, "kmovd": 32, "kmovq": 64}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in GPR_TO_K.items():
                with self.subTest(mod=mod.__name__, op=name, form="92"):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.size, row.a, row.b, row.cc),
                                     (name, len(raw), ("k", KIDX[name]),
                                      ("r", 0), 0x92))
                    self.assertEqual(row.width, 8 if name == "kmovq" else 4)
            for name, raw in K_TO_GPR.items():
                with self.subTest(mod=mod.__name__, op=name, form="93"):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.size, row.a, row.b, row.cc),
                                     (name, len(raw), ("r", 0),
                                      ("k", KIDX[name]), 0x93))
            for name, raw in MEM_TO_K.items():
                with self.subTest(mod=mod.__name__, op=name, form="90m"):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.size, row.a, row.b[0],
                                      row.cc),
                                     (name, len(raw), ("k", KIDX[name]),
                                      "m", 0x90))
            for name, raw in K_TO_MEM.items():
                with self.subTest(mod=mod.__name__, op=name, form="91m"):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.size, row.a[0], row.b,
                                      row.cc),
                                     (name, len(raw), "m",
                                      ("k", KIDX[name]), 0x91))
            for name, raw in K_TO_K.items():
                with self.subTest(mod=mod.__name__, op=name, form="90k"):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b),
                                     (name, ("k", 1), ("k", 2)))
            with self.subTest(mod=mod.__name__, op="r8-forms"):
                # kmovw r8d, k7 / kmovd r8d, k1 (VEX.R extends GPR)
                row = dec(mod, [0xC5, 0x78, 0x93, 0xC7])
                self.assertEqual((row.op, row.a, row.b),
                                 ("kmovw", ("r", 8), ("k", 7)))
                row = dec(mod, [0xC5, 0x7B, 0x93, 0xC1])
                self.assertEqual((row.op, row.a, row.b),
                                 ("kmovd", ("r", 8), ("k", 1)))
                # kmovq k7, r8 / kmovw k1, r8d (VEX.B extends GPR)
                row = dec(mod, [0xC4, 0xC1, 0xFB, 0x92, 0xF8])
                self.assertEqual((row.op, row.a, row.b),
                                 ("kmovq", ("k", 7), ("r", 8)))
                row = dec(mod, [0xC4, 0xC1, 0x78, 0x92, 0xC8])
                self.assertEqual((row.op, row.a, row.b),
                                 ("kmovw", ("k", 1), ("r", 8)))
                # kmovw k1, [r8+rcx*2+16] SIB, unscaled disp8
                row = dec(mod, [0xC4, 0xC1, 0x78, 0x90, 0x4C, 0x48, 0x10])
                self.assertEqual((row.op, row.b),
                                 ("kmovw", ("m", 8, 1, 2, 16, False)))
                # kmovb k2, [rax+8] disp8 unscaled
                row = dec(mod, MEM_TO_K["kmovb"])
                self.assertEqual(row.b, ("m", 0, None, 1, 8, False))
                # Rejected: 91 mod=3, 92 memory form, 93 memory form,
                # vvvv != 1111, L=1, m-mmmm != 1, pp/W combos with no
                # kmov (92 pp=66 W=1; 90 pp=F2; 92 pp=none W=1),
                # VEX.R extending a k operand (92), legacy 66 prefix.
                for raw in ([0xC5, 0xF8, 0x91, 0xCA],
                            [0xC5, 0xF8, 0x92, 0x08],
                            [0xC5, 0xF8, 0x93, 0x08],
                            [0xC5, 0xF0, 0x92, 0xC8],
                            [0xC5, 0xFC, 0x92, 0xC8],
                            [0xC4, 0xE2, 0xFB, 0x92, 0xE0],
                            [0xC4, 0xE1, 0xF9, 0x92, 0xE0],
                            [0xC5, 0xFA, 0x90, 0xC8],
                            [0xC4, 0xE1, 0xF8, 0x92, 0xE0],
                            [0xC5, 0x78, 0x92, 0xC8],
                            [0x66, 0xC5, 0xF8, 0x92, 0xC8]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512F/DQ/BW vectors.
            with self.subTest(mod=mod.__name__, op="gpr-to-k"):
                m = run(mod, GPR_TO_K["kmovw"], regs={0: 0x12345678})
                self.assertEqual(m.k[1], 0x5678)
                m = run(mod, GPR_TO_K["kmovb"], regs={0: 0x12345678})
                self.assertEqual(m.k[2], 0x78)
                m = run(mod, GPR_TO_K["kmovd"], regs={0: 0x89ABCDEF})
                self.assertEqual(m.k[3], 0x89ABCDEF)
                m = run(mod, GPR_TO_K["kmovq"],
                        regs={0: 0xFEDCBA9876543210})
                self.assertEqual(m.k[4], 0xFEDCBA9876543210)
            with self.subTest(mod=mod.__name__, op="k-to-gpr-zeroext"):
                for name in ("kmovw", "kmovb", "kmovd", "kmovq"):
                    kval = (1 << BITS[name]) - 1
                    m = run(mod, K_TO_GPR[name],
                            regs={0: 0xFFFFFFFFFFFFFFFF},
                            k={KIDX[name]: kval})
                    self.assertEqual(m.regs[0], kval)
                # kmovw eax, k1 with k1=0x5678 clears upper rax
                m = run(mod, K_TO_GPR["kmovw"],
                        regs={0: 0xFFFFFFFFFFFFFFFF}, k={1: 0x5678})
                self.assertEqual(m.regs[0], 0x5678)
            with self.subTest(mod=mod.__name__, op="mem-load"):
                m = run(mod, MEM_TO_K["kmovw"], regs={0: 0x1000},
                        mem={0x1000: 0xBEEF})
                self.assertEqual(m.k[1], 0xBEEF)
                m = run(mod, MEM_TO_K["kmovb"], regs={0: 0x1000},
                        mem={0x1008: 0xA5})
                self.assertEqual(m.k[2], 0xA5)
                m = run(mod, MEM_TO_K["kmovd"], regs={0: 0x1000},
                        mem={0x1000: 0xDEADBEEF})
                self.assertEqual(m.k[3], 0xDEADBEEF)
                m = run(mod, MEM_TO_K["kmovq"], regs={0: 0x1000},
                        mem={0x1000: 0x1122334455667788})
                self.assertEqual(m.k[4], 0x1122334455667788)
            with self.subTest(mod=mod.__name__, op="mem-store-width"):
                m = run(mod, K_TO_MEM["kmovw"], regs={0: 0x1000},
                        mem={0x1000: 0xFFFFFFFFFFFFFFFF}, k={1: 0x1234})
                self.assertEqual(m.memory.read(0x1000, 8),
                                 0xFFFFFFFFFFFF1234)
                m = run(mod, K_TO_MEM["kmovb"], regs={0: 0x1000},
                        mem={0x1008: 0xFFFFFFFFFFFFFFFF}, k={2: 0x5A})
                self.assertEqual(m.memory.read(0x1008, 8),
                                 0xFFFFFFFFFFFFFF5A)
                m = run(mod, K_TO_MEM["kmovd"], regs={0: 0x1000},
                        mem={0x1000: 0xFFFFFFFFFFFFFFFF},
                        k={3: 0xDEADBEEF})
                self.assertEqual(m.memory.read(0x1000, 8),
                                 0xFFFFFFFFDEADBEEF)
                m = run(mod, K_TO_MEM["kmovq"], regs={0: 0x1000},
                        mem={0x1000: 0xFFFFFFFFFFFFFFFF},
                        k={4: 0x1122334455667788})
                self.assertEqual(m.memory.read(0x1000, 8),
                                 0x1122334455667788)
            with self.subTest(mod=mod.__name__, op="k-to-k-narrow"):
                m = run(mod, K_TO_K["kmovb"],
                        k={2: 0xFEDCBA9876543210})
                self.assertEqual(m.k[1], 0x10)
                m = run(mod, K_TO_K["kmovw"],
                        k={2: 0xFEDCBA9876543210})
                self.assertEqual(m.k[1], 0x3210)
                m = run(mod, K_TO_K["kmovq"],
                        k={2: 0xFEDCBA9876543210})
                self.assertEqual(m.k[1], 0xFEDCBA9876543210)
            with self.subTest(mod=mod.__name__, op="r8-execute"):
                m = run(mod, [0xC5, 0x78, 0x93, 0xC7],
                        regs={8: 0xFFFFFFFFFFFFFFFF}, k={7: 0xABCD})
                self.assertEqual(m.regs[8], 0xABCD)
                m = run(mod, [0xC4, 0xC1, 0xFB, 0x92, 0xF8],
                        regs={8: 0xFEDCBA9876543210})
                self.assertEqual(m.k[7], 0xFEDCBA9876543210)
                m = run(mod, [0xC4, 0xC1, 0x78, 0x90, 0x4C, 0x48, 0x10],
                        regs={8: 0x1000, 1: 0x100},
                        mem={0x1210: 0xBEEF})
                self.assertEqual(m.k[1], 0xBEEF)


if __name__ == "__main__":
    unittest.main()
