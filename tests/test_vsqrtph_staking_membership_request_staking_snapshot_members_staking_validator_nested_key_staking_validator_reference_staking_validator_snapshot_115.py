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


# dest xmm1, source xmm3.
CASES = {'vsqrtph': [0x62, 0xF5, 0x7C, 0x08, 0x51, 0xCB],
         'vrcpph': [0x62, 0xF6, 0x7D, 0x08, 0x4C, 0xCB],
         'vrsqrtph': [0x62, 0xF6, 0x7D, 0x08, 0x4E, 0xCB],
         'vcvtph2pd': [0x62, 0xF5, 0x7C, 0x08, 0x5A, 0xCB],
         'vcvtpd2ph': [0x62, 0xF5, 0xFD, 0x08, 0x5A, 0xCB],
         'vcvtph2dq': [0x62, 0xF5, 0x7D, 0x08, 0x5B, 0xCB],
         'vcvtdq2ph': [0x62, 0xF5, 0x7C, 0x08, 0x5B, 0xCB],
         'vcvtph2udq': [0x62, 0xF5, 0x7C, 0x08, 0x79, 0xCB],
         'vcvtudq2ph': [0x62, 0xF5, 0x7F, 0x08, 0x7A, 0xCB]}


def packh(lanes):
    return sum(struct.unpack("<H", struct.pack("<e", v))[0] << (16 * i)
               for i, v in enumerate(lanes))


def lanesh(value, count=8):
    return [struct.unpack("<e", struct.pack(
        "<H", (value >> (16 * i)) & 0xFFFF))[0] for i in range(count)]


class Fp16CvtTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 3))
                    self.assertEqual(row.size, 6)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0x55, 0x7C, 0x08, 0x51, 0xCB])
                self.assertEqual((row.a, row.b), (("x", 9), ("x", 11)))
                # Memory and disp8 scaled by operand size:
                # 16 for vsqrtph, 4 for vcvtph2pd, 8 for vcvtph2dq.
                row = dec(mod, [0x62, 0xF5, 0x7C, 0x08, 0x51, 0x48, 0x04])
                self.assertEqual(row.b, ("m", 0, None, 1, 64, False))
                row = dec(mod, [0x62, 0xF5, 0x7C, 0x08, 0x5A, 0x48, 0x10])
                self.assertEqual(row.b, ("m", 0, None, 1, 64, False))
                row = dec(mod, [0x62, 0xF5, 0x7D, 0x08, 0x5B, 0x48, 0x08])
                self.assertEqual(row.b, ("m", 0, None, 1, 64, False))
                # Masked, zeroing, broadcast, 256-bit, vvvv not
                # reserved-1111, U=0, wrong pp/mm/W, high register.
                for raw in ([0x62, 0xF5, 0x7C, 0x09, 0x51, 0xCB],
                            [0x62, 0xF5, 0x7C, 0x88, 0x51, 0xCB],
                            [0x62, 0xF5, 0x7C, 0x18, 0x51, 0xCB],
                            [0x62, 0xF5, 0x7C, 0x28, 0x51, 0xCB],
                            [0x62, 0xF5, 0x6C, 0x08, 0x51, 0xCB],
                            [0x62, 0xF5, 0x78, 0x08, 0x51, 0xCB],
                            [0x62, 0xF5, 0x7D, 0x08, 0x51, 0xCB],
                            [0x62, 0xF6, 0x7C, 0x08, 0x51, 0xCB],
                            [0x62, 0xF5, 0xFC, 0x08, 0x51, 0xCB],
                            [0x62, 0xE5, 0x7C, 0x08, 0x51, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        inf = float("inf")
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASES['vsqrtph'], {3: packh([4.0, 2.0, 0.25, -1.0, -0.0, inf, 0.0, 9.0])})
                self.assertEqual(lanesh(m.xmm[1])[:3], [2.0, 1.4140625, 0.5])
                self.assertEqual((m.xmm[1] >> 48) & 0xFFFF, 0xFE00)
                self.assertEqual((m.xmm[1] >> 64) & 0xFFFF, 0x8000)
                self.assertEqual((m.xmm[1] >> 80) & 0xFFFF, 0x7C00)
                m = run(mod, CASES['vrcpph'], {3: packh([2.0, 4.0, 0.0, -0.0, inf, -inf, -2.0, 0.5])})
                self.assertEqual(lanesh(m.xmm[1])[:2], [0.5, 0.25])
                self.assertEqual((m.xmm[1] >> 32) & 0xFFFF, 0x7C00)
                self.assertEqual((m.xmm[1] >> 48) & 0xFFFF, 0xFC00)
                self.assertEqual(lanesh(m.xmm[1])[4:], [0.0, -0.0, -0.5, 2.0])
                m = run(mod, CASES['vrsqrtph'], {3: packh([4.0, 1.0, 0.0, -0.0, -4.0, inf, 0.25, 16.0])})
                self.assertEqual(lanesh(m.xmm[1])[:2], [0.5, 1.0])
                self.assertEqual((m.xmm[1] >> 32) & 0xFFFF, 0x7C00)
                self.assertEqual((m.xmm[1] >> 48) & 0xFFFF, 0xFC00)
                self.assertEqual((m.xmm[1] >> 64) & 0xFFFF, 0xFE00)
                self.assertEqual(lanesh(m.xmm[1])[5:], [0.0, 2.0, 0.25])
                # NaN quieted with payload preserved.
                m = run(mod, CASES['vsqrtph'], {3: 0x7D00})
                self.assertEqual(m.xmm[1] & 0xFFFF, 0x7F00)
                # ph2pd: low 2 halves to 2 doubles; pd2ph back,
                # upper bits zeroed, overflow to inf.
                src = packh([1.5, -2.5, 99.0])
                m = run(mod, CASES['vcvtph2pd'], {3: src})
                self.assertEqual(struct.unpack("<dd", struct.pack("<QQ", m.xmm[1] & ((1 << 64) - 1), m.xmm[1] >> 64)), (1.5, -2.5))
                m = run(mod, CASES['vcvtpd2ph'], {3: struct.unpack("<Q", struct.pack("<d", 1.5))[0] | struct.unpack("<Q", struct.pack("<d", 1e30))[0] << 64})
                self.assertEqual(lanesh(m.xmm[1], 2), [1.5, inf])
                self.assertEqual(m.xmm[1] >> 32, 0)
                # ph2dq/udq: truncation, indefinite on NaN/inf/negative.
                m = run(mod, CASES['vcvtph2dq'], {3: packh([3.75, -3.75, inf, 0.5])})
                self.assertEqual([struct.unpack("<i", struct.pack("<I", (m.xmm[1] >> (32 * i)) & 0xFFFFFFFF))[0] for i in range(4)], [3, -3, -2147483648, 0])
                m = run(mod, CASES['vcvtph2udq'], {3: packh([3.75, -0.5, -1.5, 65504.0])})
                self.assertEqual([(m.xmm[1] >> (32 * i)) & 0xFFFFFFFF for i in range(4)], [3, 0, 0x80000000, 65504])
                # dq2ph/udq2ph: 4 ints to 4 halves, upper zero,
                # round-to-nearest-even (2049 -> 2048, 2051 -> 2052).
                m = run(mod, CASES['vcvtdq2ph'], {3: sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate([-3, 2049, 2051, 100000]))})
                self.assertEqual(lanesh(m.xmm[1], 4), [-3.0, 2048.0, 2052.0, inf])
                self.assertEqual(m.xmm[1] >> 64, 0)
                m = run(mod, CASES['vcvtudq2ph'], {3: sum(v << (32 * i) for i, v in enumerate([0, 1, 65504, 4294967295]))})
                self.assertEqual(lanesh(m.xmm[1], 4), [0.0, 1.0, 65504.0, inf])
                # Memory source at [rax+64] for vsqrtph.
                m = run(mod, [0x62, 0xF5, 0x7C, 0x08, 0x51, 0x48, 0x04],
                        {}, {0: 0x1000}, {0x1040: packh([16.0] + [0.0] * 7)})
                self.assertEqual(lanesh(m.xmm[1])[0], 4.0)

if __name__ == "__main__":
    unittest.main()
