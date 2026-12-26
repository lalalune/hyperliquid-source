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


CASES = {'vpcmpb': [0x62, 0xF3, 0x6D, 0x08, 0x3F, 0xCB, 0x5A],
         'vpcmpw': [0x62, 0xF3, 0xED, 0x08, 0x3F, 0xCB, 0x5A],
         'vpcmpd': [0x62, 0xF3, 0x6D, 0x08, 0x1F, 0xCB, 0x5A],
         'vpcmpq': [0x62, 0xF3, 0xED, 0x08, 0x1F, 0xCB, 0x5A],
         'vpcmpub': [0x62, 0xF3, 0x6D, 0x08, 0x3E, 0xCB, 0x5A],
         'vpcmpuw': [0x62, 0xF3, 0xED, 0x08, 0x3E, 0xCB, 0x5A],
         'vpcmpud': [0x62, 0xF3, 0x6D, 0x08, 0x1E, 0xCB, 0x5A],
         'vpcmpuq': [0x62, 0xF3, 0xED, 0x08, 0x1E, 0xCB, 0x5A]}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual(
                        (row.a, row.b, row.cc, row.target),
                        (("k", 1), ("x", 3), 2, 0x5A))
                    # L'L=01, writemask, zeroing, broadcast,
                    # V'=0, pp!=66, P1 reserved bit2=0,
                    # R=0 (k8+), R'=0, wrong map,
                    # X-extended register r/m (xmm16+) and
                    # a wrong opcode are not this unmasked
                    # 128-bit form.
                    for bad in ([0x62, raw[1], raw[2], 0x28] + raw[4:],
                                [0x62, raw[1], raw[2], 0x09] + raw[4:],
                                [0x62, raw[1], raw[2], 0x88] + raw[4:],
                                [0x62, raw[1], raw[2], 0x18] + raw[4:],
                                [0x62, raw[1], raw[2], 0x00] + raw[4:],
                                [0x62, raw[1], raw[2] & 0xFC, 0x08]
                                + raw[4:],
                                [0x62, raw[1], raw[2] & 0xFB, 0x08]
                                + raw[4:],
                                [0x62, raw[1] & 0x7F, raw[2], 0x08]
                                + raw[4:],
                                [0x62, raw[1] & 0xEF, raw[2], 0x08]
                                + raw[4:],
                                [0x62, (raw[1] & 0xFC) | 1, raw[2],
                                 0x08] + raw[4:],
                                [0x62, raw[1] & 0xBF, raw[2], 0x08]
                                + raw[4:],
                                [0x62, raw[1], raw[2], 0x08, 0x3D]
                                + raw[5:]):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, bad)
            with self.subTest(mod=mod.__name__):
                # Extended sources xmm10/xmm11, dest k7.
                row = dec(mod, [0x62, 0xD3, 0x2D, 0x08, 0x3F,
                                0xFB, 0x01])
                self.assertEqual(
                    (row.op, row.a, row.b, row.cc, row.target),
                    ("vpcmpb", ("k", 7), ("x", 11), 10, 1))
                # Memory second source, EVEX disp8
                # scaled by 16 landing on [rbx+16].
                for opcode in (0x3F, 0x1F, 0x3E, 0x1E):
                    row = dec(mod, [0x62, 0xF3, 0x6D, 0x08,
                                    opcode, 0x4B, 0x01, 0x5A])
                    self.assertEqual(row.b,
                                     ("m", 3, None, 1, 16, False))
                    self.assertEqual((row.cc, row.size), (2, 8))

    def test_execute(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    # No k-mask state exists in this
                    # emulator, so executing any form
                    # must halt, never silently succeed.
                    with self.assertRaises(mod.Halt):
                        run(mod, raw, {2: 1, 3: 2}, {3: 0x1000})


if __name__ == "__main__":
    unittest.main()
