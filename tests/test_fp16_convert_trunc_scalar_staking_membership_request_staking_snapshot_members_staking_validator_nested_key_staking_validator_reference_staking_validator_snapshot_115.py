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


CASES = {
    "vcvttph2dq": [0x62, 0xF5, 0x7E, 0x08, 0x5B, 0xCA],
    "vcvttph2udq": [0x62, 0xF5, 0x7C, 0x08, 0x78, 0xCA],
    "vcvtsh2ss": [0x62, 0xF6, 0x6C, 0x08, 0x13, 0xCB],
    "vcvtss2sh": [0x62, 0xF5, 0x6C, 0x08, 0x1D, 0xCB],
    "vcvtsh2sd": [0x62, 0xF5, 0x6E, 0x08, 0x5A, 0xCB],
    "vcvtsd2sh": [0x62, 0xF5, 0xEF, 0x08, 0x5A, 0xCB],
    "vcvtsh2si": [0x62, 0xF5, 0x7E, 0x08, 0x2D, 0xC2],
    "vcvttsh2si": [0x62, 0xF5, 0x7E, 0x08, 0x2C, 0xC2],
    "vcvtsh2usi": [0x62, 0xF5, 0x7E, 0x08, 0x79, 0xC2],
    "vcvttsh2usi": [0x62, 0xF5, 0x7E, 0x08, 0x78, 0xC2],
    "vcvtsi2sh": [0x62, 0xF5, 0x6E, 0x08, 0x2A, 0xC8],
    "vcvtusi2sh": [0x62, 0xF5, 0x6E, 0x08, 0x7B, 0xC8],
}
UPPER = 0xAABBCCDDEEFF00112233445566778899
PACKED = 0x7E00_7BFF_C100_3E00


class Fp16ConvertTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF5, 0x7E, 0x08, 0x5B, 0x0B])
                self.assertEqual((row.op, row.b[0]), ("vcvttph2dq", "m"))
                self.assertEqual(dec(mod, CASES["vcvtsh2ss"]).target, 2)
                # Masked (aaa=1) and EVEX.256 (LL=01) stay unsupported.
                for raw in ([0x62, 0xF5, 0x7E, 0x09, 0x5B, 0xCA],
                            [0x62, 0xF5, 0x7E, 0x28, 0x5B, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASES["vcvttph2dq"], {2: PACKED})
                self.assertEqual(m.xmm[1], 0x80000000_0000FFE0_FFFFFFFE_00000001)
                m = run(mod, CASES["vcvttph2udq"], {2: PACKED})
                self.assertEqual(m.xmm[1], 0x80000000_0000FFE0_80000000_00000001)
                m = run(mod, CASES["vcvtsh2ss"], {2: UPPER, 3: 0x3E00})
                self.assertEqual(m.xmm[1], (UPPER & ~0xFFFFFFFF) | 0x3FC00000)
                m = run(mod, CASES["vcvtss2sh"], {2: UPPER, 3: 0x3FC00000})
                self.assertEqual(m.xmm[1], (UPPER & ~0xFFFF) | 0x3E00)
                m = run(mod, CASES["vcvtsh2sd"], {2: UPPER, 3: 0x3E00})
                self.assertEqual(m.xmm[1], (UPPER & ~0xFFFFFFFFFFFFFFFF) | 0x3FF8000000000000)
                m = run(mod, CASES["vcvtsd2sh"], {2: UPPER, 3: 0x3FF8000000000000})
                self.assertEqual(m.xmm[1], (UPPER & ~0xFFFF) | 0x3E00)
                # 2.5 rounds to even (2); -2.5 truncates to -2.
                m = run(mod, CASES["vcvtsh2si"], {2: 0x4100})
                self.assertEqual(m.regs[0], 2)
                m = run(mod, CASES["vcvttsh2si"], {2: 0xC100})
                self.assertEqual(m.regs[0], 0xFFFFFFFE)
                m = run(mod, CASES["vcvtsh2usi"], {2: 0x4100})
                self.assertEqual(m.regs[0], 2)
                m = run(mod, CASES["vcvttsh2usi"], {2: 0xBE00})
                self.assertEqual(m.regs[0], 0x80000000)
                m = run(mod, CASES["vcvtsi2sh"], {2: UPPER}, {0: 0xFFFFFFFD})
                self.assertEqual(m.xmm[1], (UPPER & ~0xFFFF) | 0xC200)
                m = run(mod, CASES["vcvtusi2sh"], {2: UPPER}, {0: 3})
                self.assertEqual(m.xmm[1], (UPPER & ~0xFFFF) | 0x4200)


if __name__ == "__main__":
    unittest.main()
