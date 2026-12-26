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


# dest xmm1, index xmm2 (EVEX.vvvv), table xmm3 (r/m)
CASES = {'vpermb': [0x62, 0xF2, 0x6D, 0x08, 0x8D, 0xCB],
         'vpermw': [0x62, 0xF2, 0xED, 0x08, 0x8D, 0xCB]}


def pack_bytes(lanes):
    return int.from_bytes(bytes(lanes), "little")


def pack_words(lanes):
    value = 0
    for i, lane in enumerate(lanes):
        value |= lane << (16 * i)
    return value


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 3))
                    self.assertEqual(row.cc, 2)
                    self.assertEqual(row.size, 6)
                    # Masked (aaa=001), L=1, L'=1, z=1, b=1 and
                    # V' extension (index xmm16+) are unsupported.
                    for p2 in (0x09, 0x28, 0x48, 0x88, 0x18, 0x00):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, raw[:3] + [p2] + raw[4:])
                    # Wrong map, reserved P0 bits, R' extension
                    # (dest xmm16+), wrong pp, P1 reserved bit
                    # clear, wrong opcode, legacy prefix first.
                    for bad in ([0x62, 0xF1, raw[2], 0x08, 0x8D, 0xCB],
                                [0x62, 0xF6, raw[2], 0x08, 0x8D, 0xCB],
                                [0x62, 0xE2, raw[2], 0x08, 0x8D, 0xCB],
                                [0x62, 0xF2, raw[2] & ~3, 0x08, 0x8D, 0xCB],
                                [0x62, 0xF2, raw[2] & ~4, 0x08, 0x8D, 0xCB],
                                [0x62, 0xF2, raw[2], 0x08, 0x8E, 0xCB],
                                [0x66] + raw):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, bad)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Extended dest/table: vpermb xmm9, xmm2, xmm10.
                row = dec(mod, [0x62, 0x52, 0x6D, 0x08, 0x8D, 0xCA])
                self.assertEqual(row.a, ("x", 9))
                self.assertEqual(row.b, ("x", 10))
                self.assertEqual(row.cc, 2)
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x8D, 0x08])
                self.assertEqual(row.b[0], "m")

    def test_execute(self):
        table_b = pack_bytes([10 + i for i in range(16)])
        table_w = pack_words([100 + i for i in range(8)])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Reversed indices reverse the table.
                m = run(mod, CASES["vpermb"],
                        {2: pack_bytes(list(range(15, -1, -1))),
                         3: table_b})
                self.assertEqual(m.xmm[1],
                                 pack_bytes([25 - i for i in range(16)]))
                # High index bits ignored: 0xF5 picks byte 5.
                m = run(mod, CASES["vpermb"],
                        {2: pack_bytes([0xF5] + [0] * 15), 3: table_b})
                self.assertEqual(m.xmm[1] & 0xFF, 15)
                m = run(mod, CASES["vpermw"],
                        {2: pack_words(list(range(7, -1, -1))),
                         3: table_w})
                self.assertEqual(m.xmm[1],
                                 pack_words([107 - i for i in range(8)]))
                # Index word 0xFFF8 picks word 0.
                m = run(mod, CASES["vpermw"],
                        {2: pack_words([0xFFF8] + [1] * 7), 3: table_w})
                self.assertEqual(m.xmm[1] & 0xFFFF, 100)
                # Memory table forms.
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x8D, 0x08],
                        {2: pack_bytes(list(range(16)))},
                        {0: 0x1000}, {0x1000: table_b})
                self.assertEqual(m.xmm[1], table_b)
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x8D, 0x08],
                        {2: pack_words(list(range(8)))},
                        {0: 0x1000}, {0x1000: table_w})
                self.assertEqual(m.xmm[1], table_w)
                # Extended registers execute.
                m = run(mod, [0x62, 0x52, 0x6D, 0x08, 0x8D, 0xCA],
                        {2: pack_bytes([1] * 16), 10: table_b})
                self.assertEqual(m.xmm[9],
                                 pack_bytes([11] * 16))

if __name__ == "__main__":
    unittest.main()
