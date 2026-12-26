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


# Merge forms: vmovss/vmovsd xmm0, xmm1, xmm2.
MERGE = {'vmovss': [197, 242, 16, 194], 'vmovsd': [197, 243, 16, 194]}
# Load forms: vmovss/vmovsd xmm0, [rax]; store forms: [rax], xmm0.
LOAD = {'vmovss': [197, 250, 16, 0], 'vmovsd': [197, 251, 16, 0]}
STORE = {'vmovss': [197, 250, 17, 0], 'vmovsd': [197, 251, 17, 0]}
# Three-byte VEX merge: xmm8, xmm9, xmm10.
EXT = {'vmovss': [196, 65, 50, 16, 194], 'vmovsd': [196, 65, 51, 16, 194]}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op in MERGE:
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, MERGE[op])
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 0), ("x", 2), 1))
                    row = dec(mod, EXT[op])
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 8), ("x", 10), 9))
                    self.assertEqual(dec(mod, LOAD[op]).op, op)
                    row = dec(mod, STORE[op])
                    self.assertEqual((row.op, row.b), (op, ("x", 0)))
                    # Memory forms reserve VEX.vvvv=1111b.
                    bad = list(LOAD[op]); bad[1] &= ~0x78
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, bad)
                    # Store to a register operand is #UD.
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, STORE[op][:-1] + [194])

    def test_execute(self):
        src1 = 0xAAAAAAAAAAAAAAAA5555555555555555
        src2 = 0x123456789ABCDEF0FEDCBA9876543210
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Merge: low lane from src2, rest from src1.
                m = run(mod, MERGE['vmovss'], {0: (1 << 128) - 1, 1: src1, 2: src2})
                self.assertEqual(m.xmm[0], (src1 & ~0xFFFFFFFF) | (src2 & 0xFFFFFFFF))
                m = run(mod, MERGE['vmovsd'], {0: (1 << 128) - 1, 1: src1, 2: src2})
                self.assertEqual(m.xmm[0], (src1 & ~0xFFFFFFFFFFFFFFFF) | (src2 & 0xFFFFFFFFFFFFFFFF))
                # Extended merge.
                m = run(mod, EXT['vmovss'], {9: src1, 10: src2})
                self.assertEqual(m.xmm[8], (src1 & ~0xFFFFFFFF) | (src2 & 0xFFFFFFFF))
                # Load: upper bits zeroed, sentinel bytes past
                # the m32/m64 source must not leak.
                for op, width in (('vmovss', 4), ('vmovsd', 8)):
                    mask = (1 << (8 * width)) - 1
                    m = run(mod, LOAD[op], {0: (1 << 128) - 1},
                            {0: 0x1000}, {0x1000: (1 << 128) - 1})
                    self.assertEqual(m.xmm[0], mask, op)
                    # Store: only low lane written.
                    m = run(mod, STORE[op], {0: src2}, {0: 0x1000},
                            {0x1000: 0})
                    self.assertEqual(m.memory.read(0x1000, 16),
                                     src2 & mask, op + " store")

if __name__ == "__main__":
    unittest.main()
