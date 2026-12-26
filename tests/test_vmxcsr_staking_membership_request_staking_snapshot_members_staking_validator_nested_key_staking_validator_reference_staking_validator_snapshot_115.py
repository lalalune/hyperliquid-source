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


# Two-byte VEX: vldmxcsr/vstmxcsr (%rax); L=1 form also valid (LIG).
CASES = {'vldmxcsr': [197, 248, 174, 16],
         'vstmxcsr': [197, 248, 174, 24]}
# Three-byte VEX, extended base r8; W=1/L=1 also valid (WIG/LIG).
EXT = {'vldmxcsr': [196, 193, 252, 174, 16],
       'vstmxcsr': [196, 193, 252, 174, 24]}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a[0], "m")
                    self.assertEqual(row.a[1], 0)
                    self.assertEqual(row.width, 4)
                    row = dec(mod, EXT[op])
                    self.assertEqual((row.op, row.a[1]), (op, 8))
                    # L=1 accepted: VEX.LIG.
                    self.assertEqual(dec(mod, [raw[0], raw[1] | 4] + raw[2:]).op, op)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # VEX.vvvv reserved (must be 1111b): #UD.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [197, 240, 174, 16])
                # pp must be 00.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [197, 249, 174, 16])
                # Register operand (mod=11) is #UD, m32 only.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [197, 248, 174, 208])
                # /0 is not vldmxcsr/vstmxcsr.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [197, 248, 174, 0])

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Default MXCSR (reset 0x1F80) stores as 4 bytes,
                # leaving neighbouring sentinel bytes untouched.
                m = run(mod, CASES['vstmxcsr'], {}, {0: 0x1000},
                        {0x1000: 0xFFFFFFFFFFFFFFFF})
                self.assertEqual(m.memory.read(0x1000, 4), 0x1F80)
                self.assertEqual(m.memory.bytes_at(0x1004, 4),
                                 b"\xff\xff\xff\xff")
                # Load then store round-trips the exact value.
                m = run(mod, CASES['vldmxcsr'], {}, {0: 0x1000},
                        {0x1000: 0x0000FFC0})
                self.assertEqual(m.mxcsr, 0xFFC0)
                m.step(dec(mod, CASES['vstmxcsr']))
                self.assertEqual(m.memory.read(0x1000, 4), 0xFFC0)
                # Extended-base form executes against r8.
                m = run(mod, EXT['vldmxcsr'], {}, {8: 0x2000},
                        {0x2000: 0x00001F80})
                self.assertEqual(m.mxcsr, 0x1F80)
                # Reserved bits 31:16 set on load faults.
                with self.assertRaises(mod.Halt):
                    run(mod, CASES['vldmxcsr'], {}, {0: 0x1000},
                        {0x1000: 0x00010000})

if __name__ == "__main__":
    unittest.main()
