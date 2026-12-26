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
    "vbroadcastss": [0x62, 0xF2, 0x7D, 0x08, 0x18, 0xCB],
    "vbroadcastsd": [0x62, 0xF2, 0xFD, 0x28, 0x19, 0xCB],
    "vbroadcastf32x4": [0x62, 0xF2, 0x7D, 0x48, 0x1A, 0x08],
    "vbroadcastf64x2": [0x62, 0xF2, 0xFD, 0x28, 0x1A, 0x08],
    "vbroadcastf32x8": [0x62, 0xF2, 0x7D, 0x48, 0x1B, 0x08],
    "vbroadcastf64x4": [0x62, 0xF2, 0xFD, 0x48, 0x1B, 0x08],
    "vpbroadcastb": [0x62, 0xF2, 0x7D, 0x08, 0x78, 0xCB],
    "vpbroadcastw": [0x62, 0xF2, 0x7D, 0x08, 0x79, 0xCB],
    "vpbroadcastd": [0x62, 0xF2, 0x7D, 0x08, 0x58, 0xCB],
    "vpbroadcastq": [0x62, 0xF2, 0xFD, 0x08, 0x59, 0xCB],
}
SRC = 0x0102030405060708
EXPECTED = {
    "vbroadcastss": 0x05060708 * ((1 << 128) - 1) // 0xFFFFFFFF,
    "vpbroadcastb": int.from_bytes(bytes([0x08] * 16), "little"),
    "vpbroadcastw": int.from_bytes(b"\x08\x07" * 8, "little"),
    "vpbroadcastd": 0x05060708 * ((1 << 128) - 1) // 0xFFFFFFFF,
    "vpbroadcastq": SRC | SRC << 64,
}
WIDE = ["vbroadcastsd", "vbroadcastf32x4", "vbroadcastf64x2",
        "vbroadcastf32x8", "vbroadcastf64x4"]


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
                # Register source, memory source, scaled disp8.
                self.assertEqual(
                    dec(mod, CASES["vbroadcastss"]).b, ("x", 3))
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x08, 0x18, 0x08])
                self.assertEqual(row.b[0], "m")
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x08, 0x18,
                                0x48, 0x02])
                self.assertEqual(row.b, ("m", 0, None, 1, 8, False))
                # Extended registers: xmm9 dest, xmm11 source.
                row = dec(mod, [0x62, 0x52, 0x7D, 0x08, 0x18, 0xCB])
                self.assertEqual((row.a, row.b),
                                 (("x", 9), ("x", 11)))
                raw = CASES["vbroadcastss"]
                # Writemask, zeroing, broadcast bit, V'=0,
                # pp!=66, vvvv!=1111, R' extended, wrong map,
                # X-extended register r/m, L'L=11, wrong W,
                # vbroadcastsd at L'L=00 and vbroadcastf32x8
                # at L'L=01 are not modelled forms.
                for bad in ([0x62, raw[1], raw[2], 0x09] + raw[4:],
                            [0x62, raw[1], raw[2], 0x88] + raw[4:],
                            [0x62, raw[1], raw[2], 0x18] + raw[4:],
                            [0x62, raw[1], raw[2], 0x00] + raw[4:],
                            [0x62, raw[1], raw[2] & 0xFC, 0x08]
                            + raw[4:],
                            [0x62, raw[1], 0x75, 0x08] + raw[4:],
                            [0x62, raw[1] & 0xEF, raw[2], 0x08]
                            + raw[4:],
                            [0x62, (raw[1] & 0xFC) | 1, raw[2],
                             0x08] + raw[4:],
                            [0x62, raw[1] & 0xBF, raw[2], 0x08]
                            + raw[4:],
                            [0x62, raw[1], raw[2], 0x68] + raw[4:],
                            [0x62, raw[1], 0xFD, 0x08] + raw[4:],
                            [0x62, 0xF2, 0xFD, 0x08, 0x19, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x28, 0x1B, 0x08]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, bad)

    def test_execute(self):
        for mod in MODS:
            for op, expected in EXPECTED.items():
                with self.subTest(mod=mod.__name__, op=op):
                    m = run(mod, CASES[op], {3: SRC})
                    self.assertEqual(m.xmm[1], expected)
                    self.assertEqual(m.xmm[3], SRC)
            with self.subTest(mod=mod.__name__):
                # Memory source via scaled disp8: [rax+8].
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x18,
                              0x48, 0x02],
                        {}, {0: 0x1000}, {0x1008: 0x05060708})
                self.assertEqual(m.xmm[1],
                                 EXPECTED["vbroadcastss"])
                # Wider destinations halt: no ymm/zmm state.
                for op in WIDE:
                    with self.assertRaises(mod.Halt):
                        run(mod, CASES[op], {3: SRC},
                            {0: 0x1000})
                # 256-bit vbroadcastss also halts.
                with self.assertRaises(mod.Halt):
                    run(mod, [0x62, 0xF2, 0x7D, 0x28, 0x18, 0xCB],
                        {3: SRC})


if __name__ == "__main__":
    unittest.main()
