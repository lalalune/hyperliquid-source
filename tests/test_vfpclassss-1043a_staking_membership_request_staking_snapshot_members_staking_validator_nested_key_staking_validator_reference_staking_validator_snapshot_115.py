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


BASE = [0x62, 0xF3, 0x7D, 0x08, 0x67, 0xCB, 0x5A]  # k1, xmm3, 0x5a
HIGH = [0x62, 0xD3, 0x7D, 0x08, 0x67, 0xFA, 0xFF]  # k7, xmm10, 0xff
MEM = [0x62, 0xF3, 0x7D, 0x08, 0x67, 0x08, 1]  # k1, [rax], 1
MEM16 = [0x62, 0xF3, 0x7D, 0x08, 0x67, 0x48, 0x04, 2]  # [rax+16] disp8=4, 2
SIB = [0x62, 0xB3, 0x7D, 0x08, 0x67, 0x0C, 0x01, 4]  # [rcx+r8], 4


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vfpclassss", ("k", 1), ("x", 3), 0x5A, 7, 4))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 7), ("x", 10), 0xFF))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 1), ("m", 0, None, 1, 0, False), 1))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2, 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 4))
                # writemask, z, z+mask, EVEX.b, L'L != 00,
                # V'=0, pp none/F3/F2, W=1, EVEX.vvvv != 1111,
                # m-mmmm 00/0F/0F38, opcode 66/68/65, reserved P0 bit, EVEX.b memory, R or R'
                # clear, source xmm17, legacy prefix or REX
                for raw in ([0x62, 0xF3, 0x7D, 0x0A, 0x67, 0xCB, 0x5A],
                            [0x62, 0xF3, 0x7D, 0x88, 0x67, 0xCB, 0x5A],
                            [0x62, 0xF3, 0x7D, 0x8A, 0x67, 0xCB, 0x5A],
                            [0x62, 0xF3, 0x7D, 0x18, 0x67, 0xCB, 0x5A],
                            [0x62, 0xF3, 0x7D, 0x28, 0x67, 0xCB, 0x5A],
                            [0x62, 0xF3, 0x7D, 0x48, 0x67, 0xCB, 0x5A],
                            [0x62, 0xF3, 0x7D, 0x68, 0x67, 0xCB, 0x5A],
                            [0x62, 0xF3, 0x7D, 0x00, 0x67, 0xCB, 0x5A],
                            [0x62, 0xF3, 0x7C, 0x08, 0x67, 0xCB, 0x5A],
                            [0x62, 0xF3, 0x7E, 0x08, 0x67, 0xCB, 0x5A],
                            [0x62, 0xF3, 0x7F, 0x08, 0x67, 0xCB, 0x5A],
                            [0x62, 0xF3, 0xFD, 0x08, 0x67, 0xCB, 0x5A],
                            [0x62, 0xF3, 0x75, 0x08, 0x67, 0xCB, 0x5A],
                            [0x62, 0xF0, 0x7D, 0x08, 0x67, 0xCB, 0x5A],
                            [0x62, 0xF1, 0x7D, 0x08, 0x67, 0xCB, 0x5A],
                            [0x62, 0xF2, 0x7D, 0x08, 0x67, 0xCB, 0x5A],
                            [0x62, 0xF3, 0x7D, 0x08, 0x66, 0xCB, 0x5A],
                            [0x62, 0xF3, 0x7D, 0x08, 0x68, 0xCB, 0x5A],
                            [0x62, 0xF7, 0x7D, 0x08, 0x67, 0xCB, 0x5A],
                            [0x62, 0xF3, 0x7D, 0x18, 0x67, 0x08, 0x01],
                            [0x62, 0xF3, 0x7D, 0x08, 0x65, 0xCB, 0x5A],
                            [0x62, 0x73, 0x7D, 0x08, 0x67, 0xCB, 0x5A],
                            [0x62, 0xE3, 0x7D, 0x08, 0x67, 0xCB, 0x5A],
                            [0x62, 0xB3, 0x7D, 0x08, 0x67, 0xC9, 0x5A],
                            [0x66, 0x62, 0xF3, 0x7D, 0x08, 0x67, 0xCB, 0x5A],
                            [0x48, 0x62, 0xF3, 0x7D, 0x08, 0x67, 0xCB, 0x5A]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # No k-mask state exists in this emulator, so
        # executing must halt, never silently succeed.
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                with self.assertRaises(mod.Halt):
                    run(mod, BASE, {3: 0x7FC00000})
                with self.assertRaises(mod.Halt):
                    run(mod, MEM, {}, {0: 0x1000}, {0x1000: 0})


if __name__ == "__main__":
    unittest.main()
