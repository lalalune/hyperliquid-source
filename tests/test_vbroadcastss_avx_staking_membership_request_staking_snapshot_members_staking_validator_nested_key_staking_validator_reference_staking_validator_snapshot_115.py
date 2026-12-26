import pathlib
import struct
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


def run(mod, raw, xmm, regs=None):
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
    machine.step(dec(mod, raw))
    return machine


# vbroadcastss xmm0, xmm1 = c4 e2 79 18 c1 (as/objdump verified)
RAW = [0xC4, 0xE2, 0x79, 0x18, 0xC1]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, RAW)
                self.assertEqual(row.op, "vbroadcastss")
                self.assertEqual(row.a, ("x", 0))
                self.assertEqual(row.b, ("x", 1))
                self.assertEqual(row.width, 4)
                # extended regs: vbroadcastss xmm8, xmm10
                row = dec(mod, [0xC4, 0x42, 0x79, 0x18, 0xC2])
                self.assertEqual(row.a, ("x", 8))
                self.assertEqual(row.b, ("x", 10))
                # memory source: vbroadcastss xmm0, [rax]
                row = dec(mod, [0xC4, 0xE2, 0x79, 0x18, 0x00])
                self.assertEqual(row.op, "vbroadcastss")
                self.assertNotEqual(row.b[0], "x")
                # L=1 (ymm form, byte 0x7D) and vvvv != 1111
                # (0x71) are not the 128-bit form: must not
                # decode as vbroadcastss
                for bad in ([0xC4, 0xE2, 0x7D, 0x18, 0xC1],
                            [0xC4, 0xE2, 0x71, 0x18, 0xC1],
                            [0xC4, 0xE2, 0x79, 0x19, 0x00],
                            [0xC4, 0xE2, 0x79, 0x1A, 0x00]):
                    try:
                        row = dec(mod, bad)
                    except Exception:
                        continue
                    self.assertNotEqual(row.op, "vbroadcastss", bad)

    def test_execute(self):
        full = (1 << 128) - 1
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # register source: only low dword replicated
                src = 0xDEADBEEFCAFEBABE123456789ABCDEF0
                m = run(mod, RAW, {0: full, 1: src})
                lane = src & 0xFFFFFFFF
                self.assertEqual(m.xmm[0], lane * 0x00000001000000010000000100000001)
                # extended registers
                m = run(mod, [0xC4, 0x42, 0x79, 0x18, 0xC2],
                        {8: full, 10: 0x3F800000 | full << 32 & full})
                self.assertEqual(m.xmm[8],
                                 0x3F800000 * 0x00000001000000010000000100000001)
                # memory source m32 at [rax]
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [full] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = machine.of = False
                machine.pf = machine.af = False
                machine.regs[0] = 0x40
                machine.memory.write(0x40, 4, 0xBF000000)
                machine.step(dec(mod, [0xC4, 0xE2, 0x79, 0x18, 0x00]))
                self.assertEqual(machine.xmm[0],
                                 0xBF000000 * 0x00000001000000010000000100000001)

if __name__ == "__main__":
    unittest.main()
