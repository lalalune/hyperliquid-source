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


# vmpsadbw xmm0, xmm1, xmm2, 0x1b = c4 e3 71 42 c2 1b
# (as/objdump verified)
RAW = [0xC4, 0xE3, 0x71, 0x42, 0xC2, 0x1B]


def pack(byte_list):
    return sum(b << (8 * i) for i, b in enumerate(byte_list))


def expected(first_bytes, second_bytes, imm):
    imm &= 7
    words = []
    for j in range(8):
        words.append(sum(
            abs(first_bytes[((imm >> 2) & 1) * 4 + j + k]
                - second_bytes[(imm & 3) * 4 + k])
            for k in range(4)))
    return sum(w << (16 * j) for j, w in enumerate(words))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, RAW)
                self.assertEqual(row.op, "vmpsadbw")
                self.assertEqual(row.a, ("x", 0))
                self.assertEqual(row.b, ("x", 2))
                self.assertEqual(row.cc, 1)
                self.assertEqual(row.target, 0x1B)
                self.assertEqual(row.width, 16)
                # extended: vmpsadbw xmm8, xmm9, xmm10, 5
                row = dec(mod, [0xC4, 0x43, 0x31, 0x42, 0xC2, 0x05])
                self.assertEqual(row.a, ("x", 8))
                self.assertEqual(row.b, ("x", 10))
                self.assertEqual(row.cc, 9)
                self.assertEqual(row.target, 5)
                # memory second source: vmpsadbw xmm0, xmm1, [rax], 0
                row = dec(mod, [0xC4, 0xE3, 0x71, 0x42, 0x00, 0x00])
                self.assertEqual(row.op, "vmpsadbw")
                self.assertNotEqual(row.b[0], "x")
                # L=1 (0x75), W=1 (0xF1), map 2 (0xE2),
                # pp=00 (0x70), opcode 0x41: not vmpsadbw
                for bad in ([0xC4, 0xE3, 0x75, 0x42, 0xC2, 0x00],
                            [0xC4, 0xE3, 0xF1, 0x42, 0xC2, 0x00],
                            [0xC4, 0xE2, 0x71, 0x42, 0xC2, 0x00],
                            [0xC4, 0xE3, 0x70, 0x42, 0xC2, 0x00],
                            [0xC4, 0xE3, 0x71, 0x41, 0xC2, 0x00]):
                    try:
                        row = dec(mod, bad)
                    except Exception:
                        continue
                    self.assertNotEqual(row.op, "vmpsadbw", bad)

    def test_execute(self):
        first_bytes = [i * 10 for i in range(16)]
        second_bytes = list(range(16))
        first, second = pack(first_bytes), pack(second_bytes)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # imm8=0: hardware-checked (_mm_mpsadbw_epu8)
                m = run(mod, [0xC4, 0xE3, 0x71, 0x42, 0xC2, 0x00],
                        {0: (1 << 128) - 1, 1: first, 2: second})
                words = [(m.xmm[0] >> (16 * j)) & 0xFFFF
                         for j in range(8)]
                self.assertEqual(
                    words, [54, 94, 134, 174, 214, 254, 294, 334])
                # imm8=7 and imm8=0x1b (high bits ignored, =3)
                for imm in (7, 0x1B, 0xFF):
                    m = run(mod, [0xC4, 0xE3, 0x71, 0x42, 0xC2, imm],
                            {1: first, 2: second})
                    self.assertEqual(
                        m.xmm[0],
                        expected(first_bytes, second_bytes, imm))
                # extended registers, imm8=5
                m = run(mod, [0xC4, 0x43, 0x31, 0x42, 0xC2, 0x05],
                        {9: first, 10: second})
                self.assertEqual(
                    m.xmm[8], expected(first_bytes, second_bytes, 5))
                # memory second source at [rax], imm8=0
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [0] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = machine.of = False
                machine.pf = machine.af = False
                machine.regs[0] = 0x40
                machine.xmm[1] = first
                machine.memory.write(0x40, 16, second)
                machine.step(dec(mod, [0xC4, 0xE3, 0x71, 0x42, 0x00, 0x00]))
                self.assertEqual(
                    machine.xmm[0],
                    expected(first_bytes, second_bytes, 0))

if __name__ == "__main__":
    unittest.main()
