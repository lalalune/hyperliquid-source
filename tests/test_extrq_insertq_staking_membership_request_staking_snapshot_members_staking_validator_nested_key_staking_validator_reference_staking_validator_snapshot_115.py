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


# Immediate forms: extrq xmm0, 8, 4 / insertq xmm0, xmm2, 8, 4.
CASES = {'extrq': [0x66, 0x0F, 0x78, 0xC0, 8, 4],
         'insertq': [0xF2, 0x0F, 0x78, 0xC2, 8, 4]}
# Register forms: extrq xmm0, xmm2 / insertq xmm0, xmm2.
REG = {'extrq': [0x66, 0x0F, 0x79, 0xC2],
       'insertq': [0xF2, 0x0F, 0x79, 0xC2]}
# Extended: extrq xmm8, 0, 0 (length 0 = 64) / insertq xmm8, xmm10, 16, 8.
EXT = {'extrq': [0x66, 0x41, 0x0F, 0x78, 0xC0, 0, 0],
       'insertq': [0xF2, 0x45, 0x0F, 0x78, 0xC2, 16, 8]}
DEST = 0x1122334455667788


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASES['extrq'])
                self.assertEqual((row.op, row.a, row.cc, row.target),
                                 ('extrq', ('x', 0), 8, 4))
                row = dec(mod, CASES['insertq'])
                self.assertEqual((row.op, row.a, row.b, row.cc, row.target),
                                 ('insertq', ('x', 0), ('x', 2), 8, 4))
                for op, raw in REG.items():
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ('x', 0), ('x', 2), -1))
                row = dec(mod, EXT['extrq'])
                self.assertEqual((row.op, row.a, row.cc, row.target),
                                 ('extrq', ('x', 8), 0, 0))
                row = dec(mod, EXT['insertq'])
                self.assertEqual((row.op, row.a, row.b, row.cc, row.target),
                                 ('insertq', ('x', 8), ('x', 10), 16, 8))
                # No-prefix 0F 78 is VMREAD, not extrq: undecodable.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0x0F, 0x78, 0xC0, 8, 4])
                # Memory operand form does not exist.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0x66, 0x0F, 0x79, 0x02])

    def test_execute(self):
        full = DEST | (((1 << 64) - 1) << 64)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # extrq len 8 idx 4: bits 11:4 of DEST = 0x78,
                # zero-extended, high quadword zeroed.
                m = run(mod, CASES['extrq'], {0: full})
                self.assertEqual(m.xmm[0], 0x78)
                # Register form: length/index in SRC bits 5:0/13:8.
                m = run(mod, REG['extrq'], {0: full, 2: (4 << 8) | 8})
                self.assertEqual(m.xmm[0], 0x78)
                self.assertEqual(m.xmm[2], (4 << 8) | 8)
                # insertq len 8 idx 4 of SRC low byte 0xAB into DEST.
                m = run(mod, CASES['insertq'], {0: full, 2: 0xAB})
                self.assertEqual(m.xmm[0], 0x1122334455667AB8)
                self.assertEqual(m.xmm[2], 0xAB)
                # Register form: length/index in SRC bits 69:64/77:72.
                spec = (4 << 72) | (8 << 64) | 0xAB
                m = run(mod, REG['insertq'], {0: full, 2: spec})
                self.assertEqual(m.xmm[0], 0x1122334455667AB8)
                self.assertEqual(m.xmm[2], spec)
                # Extended extrq length 0 means 64: low quadword kept.
                m = run(mod, EXT['extrq'], {8: full})
                self.assertEqual(m.xmm[8], DEST)
                # Extended insertq len 16 idx 8.
                m = run(mod, EXT['insertq'], {8: full, 10: 0xBEEF})
                self.assertEqual(m.xmm[8],
                                 (DEST & ~(0xFFFF << 8)) | (0xBEEF << 8))
                self.assertEqual(m.xmm[10], 0xBEEF)

if __name__ == "__main__":
    unittest.main()
