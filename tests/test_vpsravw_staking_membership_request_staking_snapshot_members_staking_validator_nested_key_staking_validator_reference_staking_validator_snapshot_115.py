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


# dest xmm1, src1 xmm2 (EVEX.vvvv), counts xmm3 (r/m)
RAW = [0x62, 0xF2, 0xED, 0x08, 0x11, 0xCB]
SRC = [-32768, -1000, 1000, 32767, -1, 16384, -256, 12345]
CNT = [0, 1, 15, 16, 31, 255, 8, 4]
OUT = [-32768, -500, 0, 0, -1, 0, -1, 771]


def pack(words):
    value = 0
    for i, w in enumerate(words):
        value |= (w & 0xFFFF) << (16 * i)
    return value


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, RAW)
                self.assertEqual(row.op, "vpsravw")
                self.assertEqual(row.size, len(RAW))
                self.assertEqual((row.a, row.b, row.cc, row.width),
                                 (("x", 1), ("x", 3), 2, 16))
                # masked aaa=1, 256-bit, 512-bit, zeroing,
                # broadcast, V'=0 (src1 xmm16+)
                for p2 in (0x09, 0x28, 0x48, 0x88, 0x18, 0x00):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, RAW[:3] + [p2] + RAW[4:])
                # wrong mm, reserved P0 bits, dest xmm16+,
                # W=0, wrong pp, P1 reserved bit clear,
                # wrong opcode, legacy 66/REX prefix
                for bad in ([0x62, 0xF1, 0xED, 0x08, 0x11, 0xCB],
                            [0x62, 0xF6, 0xED, 0x08, 0x11, 0xCB],
                            [0x62, 0xE2, 0xED, 0x08, 0x11, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x11, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x08, 0x11, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x08, 0x11, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x12, 0xCB],
                            [0x66] + RAW, [0x48] + RAW):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, bad)
                # vpsravw xmm9, xmm2, xmm10
                row = dec(mod, [0x62, 0x52, 0xED, 0x08, 0x11, 0xCA])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 10), 2))
                # vpsravw xmm1, xmm2, [rax+16] disp8x16
                row = dec(mod, [0x62, 0xF2, 0xED, 0x08, 0x11, 0x48, 0x01])
                self.assertEqual((row.a, row.b[0], row.b[4], row.cc),
                                 (("x", 1), "m", 16, 2))

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, RAW, {1: (1 << 128) - 1,
                                   2: pack(SRC), 3: pack(CNT)})
                self.assertEqual(m.xmm[1], pack(OUT))
                # memory counts at [rax+16]
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x11, 0x48, 0x01],
                        {2: pack(SRC)}, {0: 0x1000},
                        {0x1000: pack([7] * 8), 0x1010: pack(CNT)})
                self.assertEqual(m.xmm[1], pack(OUT))
                # dest aliases src1: vpsravw xmm2, xmm2, xmm3
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x11, 0xD3],
                        {2: pack(SRC), 3: pack(CNT)})
                self.assertEqual(m.xmm[2], pack(OUT))
                # extended registers
                m = run(mod, [0x62, 0x52, 0xED, 0x08, 0x11, 0xCA],
                        {2: pack(SRC), 10: pack(CNT)})
                self.assertEqual(m.xmm[9], pack(OUT))


if __name__ == "__main__":
    unittest.main()
