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


# Encodings verified with gcc/objdump ({evex} forms).
CASES = {
    "vpshufb": [0x62, 0xF2, 0x6D, 0x08, 0x00, 0xCB],
    "vpshufd": [0x62, 0xF1, 0x7D, 0x08, 0x70, 0xCA, 0x1B],
    "vpshufhw": [0x62, 0xF1, 0x7E, 0x08, 0x70, 0xCA, 0x1B],
    "vpshuflw": [0x62, 0xF1, 0x7F, 0x08, 0x70, 0xCA, 0x1B],
}
DWORDS = [0x11111111, 0x22222222, 0x33333333, 0x44444444]
WORDS = [0x1000 + i for i in range(16)]
SRC_D = sum(v << (32 * i) for i, v in enumerate(DWORDS))
SRC_W = sum(v << (16 * i) for i, v in enumerate(WORDS))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual(row.a, ("x", 1))
            with self.subTest(mod=mod.__name__):
                self.assertEqual(dec(mod, CASES["vpshufb"]).b,
                                 ("x", 3))
                self.assertEqual(dec(mod, CASES["vpshufb"]).cc & 15, 2)
                self.assertEqual(dec(mod, CASES["vpshufd"]).b,
                                 ("x", 2))
                self.assertEqual(dec(mod, CASES["vpshufd"]).target,
                                 0x1B)
                # Memory source, scaled disp8: [rax+16].
                row = dec(mod, [0x62, 0xF1, 0x7D, 0x08, 0x70,
                                0x48, 0x01, 0x1B])
                self.assertEqual(row.b, ("m", 0, None, 1, 16, False))
                # Extended registers.
                row = dec(mod, [0x62, 0x51, 0x7D, 0x08, 0x70,
                                0xCB, 0x1B])
                self.assertEqual((row.a, row.b),
                                 (("x", 9), ("x", 11)))
                row = dec(mod, [0x62, 0x52, 0x2D, 0x08, 0x00, 0xCB])
                self.assertEqual((row.a, row.b, row.cc & 15),
                                 (("x", 9), ("x", 11), 10))
                raw = CASES["vpshufd"]
                # Writemask, zeroing, broadcast bit, V'=0,
                # pp=00, vvvv!=1111, R'-extended dest,
                # wrong map, X-extended register r/m,
                # L'L=11, W=1 are not modelled forms.
                for bad in ([0x62, raw[1], raw[2], 0x09] + raw[4:],
                            [0x62, raw[1], raw[2], 0x88] + raw[4:],
                            [0x62, raw[1], raw[2], 0x18] + raw[4:],
                            [0x62, raw[1], raw[2], 0x00] + raw[4:],
                            [0x62, raw[1], 0x7C, 0x08] + raw[4:],
                            [0x62, raw[1], 0x75, 0x08] + raw[4:],
                            [0x62, raw[1] & 0xEF, raw[2], 0x08]
                            + raw[4:],
                            [0x62, (raw[1] & 0xFC) | 3, raw[2],
                             0x08] + raw[4:],
                            [0x62, raw[1] & 0xBF, raw[2], 0x08]
                            + raw[4:],
                            [0x62, raw[1], raw[2], 0x68] + raw[4:],
                            [0x62, raw[1], 0xFD, 0x08] + raw[4:],
                            [0x62, 0xF2, 0x6C, 0x08, 0x00, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x00, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, bad)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # imm8 0x1B reverses the selected lanes.
                m = run(mod, CASES["vpshufd"], {2: SRC_D})
                self.assertEqual(m.xmm[1], sum(
                    DWORDS[3 - i] << (32 * i) for i in range(4)))
                m = run(mod, CASES["vpshuflw"], {2: SRC_W})
                self.assertEqual(m.xmm[1],
                                 (SRC_W & ~0xFFFFFFFFFFFFFFFF) | sum(
                                     WORDS[3 - i] << (16 * i)
                                     for i in range(4)))
                m = run(mod, CASES["vpshufhw"], {2: SRC_W})
                self.assertEqual(m.xmm[1],
                                 (SRC_W & 0xFFFFFFFFFFFFFFFF) | sum(
                                     WORDS[7 - i] << (16 * (4 + i))
                                     for i in range(4)))
                # vpshufb: index bytes, high bit zeroes.
                base = int.from_bytes(bytes(range(16)), "little")
                idx = int.from_bytes(
                    bytes([15, 0, 0x80, 3] + [1] * 12), "little")
                m = run(mod, CASES["vpshufb"], {2: base, 3: idx})
                self.assertEqual(m.xmm[1], int.from_bytes(
                    bytes([15, 0, 0, 3] + [1] * 12), "little"))
                self.assertEqual(m.xmm[2], base)
                # Memory source via scaled disp8: [rax+16].
                m = run(mod, [0x62, 0xF1, 0x7D, 0x08, 0x70,
                              0x48, 0x01, 0x1B],
                        {}, {0: 0x1000}, {0x1010: SRC_D})
                self.assertEqual(m.xmm[1], sum(
                    DWORDS[3 - i] << (32 * i) for i in range(4)))
                # Wider destinations halt: no ymm/zmm state.
                for raw in ([0x62, 0xF1, 0x7D, 0x28, 0x70, 0xCA,
                             0x1B],
                            [0x62, 0xF2, 0x6D, 0x28, 0x00, 0xCB]):
                    with self.assertRaises(mod.Halt):
                        run(mod, raw, {2: SRC_D, 3: SRC_D})


if __name__ == "__main__":
    unittest.main()
