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


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (k or {}).items():
        machine.k[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vpbroadcastb/w/d/q xmm1{k2}, eax/rax
CASES = {"vpbroadcastb": [0x62, 0xF2, 0x7D, 0x0A, 0x7A, 0xC8],
         "vpbroadcastw": [0x62, 0xF2, 0x7D, 0x0A, 0x7B, 0xC8],
         "vpbroadcastd": [0x62, 0xF2, 0x7D, 0x0A, 0x7C, 0xC8],
         "vpbroadcastq": [0x62, 0xF2, 0xFD, 0x0A, 0x7C, 0xC8]}
INIT = (1 << 128) - 1


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, 6)
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("r", 0), 2))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x8A, 0x7A, 0xC8])
                self.assertEqual(row.cc, 2 | (1 << 16))
                row = dec(mod, [0x62, 0xD2, 0x7D, 0x0A, 0x7B, 0xC8])
                self.assertEqual(row.b, ("r", 8))
                row = dec(mod, [0x62, 0x52, 0xFD, 0x8A, 0x7C, 0xCF])
                self.assertEqual((row.a, row.b), (("x", 9), ("r", 15)))
                for raw in ([0x62, 0xF2, 0x7D, 0x08, 0x7A, 0xC8],
                            [0x62, 0xF2, 0x7D, 0x2A, 0x7A, 0xC8],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x7A, 0xC8],
                            [0x62, 0xF2, 0x7C, 0x0A, 0x7A, 0xC8],
                            [0x62, 0xF3, 0x7D, 0x0A, 0x7A, 0xC8],
                            [0x62, 0xF2, 0x75, 0x0A, 0x7A, 0xC8],
                            [0x62, 0xF2, 0x7D, 0x02, 0x7A, 0xC8],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x7A, 0xC8],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x7B, 0xC8],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x7A, 0x48, 0x01],
                            [0x62, 0x22, 0x7D, 0x0A, 0x7A, 0xC8],
                            [0x62, 0xB2, 0x7D, 0x0A, 0x7A, 0xC8]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native AVX512BW/VL: eax=0xaabbccdd, k2=0x5a3c,
        # xmm1 all-ones before each instruction.
        want = {"vpbroadcastb": 0xFFDDFFDDDDFFDDFF_FFFFDDDDDDDDFFFF,
                "vpbroadcastw": 0xFFFFFFFFCCDDCCDD_CCDDCCDDFFFFFFFF,
                "vpbroadcastd": 0xAABBCCDDAABBCCDD_FFFFFFFFFFFFFFFF}
        for mod in MODS:
            for op, expected in want.items():
                with self.subTest(mod=mod.__name__, op=op):
                    m = run(mod, CASES[op], {1: INIT},
                            regs={0: 0xAABBCCDD}, k={2: 0x5A3C, 1: 0xFFFF})
                    self.assertEqual(m.xmm[1], expected)
            with self.subTest(mod=mod.__name__, op="b-zero"):
                m = run(mod, [0x62, 0xF2, 0x7D, 0x8A, 0x7A, 0xC8],
                        {1: INIT}, regs={0: 0xAABBCCDD}, k={2: 0x5A3C})
                self.assertEqual(m.xmm[1],
                                 0x00DD00DDDD00DD00_0000DDDDDDDD0000)
            with self.subTest(mod=mod.__name__, op="q-merge-zero"):
                m = run(mod, CASES["vpbroadcastq"], {1: INIT},
                        regs={0: 0x1122334455667788}, k={2: 0b10})
                self.assertEqual(m.xmm[1],
                                 0x1122334455667788_FFFFFFFFFFFFFFFF)
                m = run(mod, [0x62, 0xF2, 0xFD, 0x8A, 0x7C, 0xC8],
                        {1: INIT}, regs={0: 0x1122334455667788},
                        k={2: 0b10})
                self.assertEqual(m.xmm[1], 0x1122334455667788 << 64)
            with self.subTest(mod=mod.__name__, op="r8d-xmm9-r15"):
                m = run(mod, [0x62, 0xD2, 0x7D, 0x0A, 0x7B, 0xC8],
                        {1: 0}, regs={8: 0x12345678}, k={2: 0xFF})
                self.assertEqual(m.xmm[1], int.from_bytes(
                    b"xV" * 8, "little"))
                m = run(mod, [0x62, 0x52, 0xFD, 0x8A, 0x7C, 0xCF],
                        {9: INIT}, regs={15: 0x1122334455667788},
                        k={2: 0b01})
                self.assertEqual(m.xmm[9], 0x1122334455667788)

if __name__ == "__main__":
    unittest.main()
