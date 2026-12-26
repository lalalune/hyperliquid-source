import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hl_quantities_ring_map_115  # noqa: E402
import hl_storage_owned_home_path_115  # noqa: E402

MODS = (hl_quantities_ring_map_115, hl_storage_owned_home_path_115)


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


def run(mod, raw, regs, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    if mem:
        machine.memory.mem.update(mem)
    for index, value in regs.items():
        machine.regs[index] = value
    machine.step(dec(mod, raw))
    return machine


QWORD = 0x112233445566BEEF
MEM = {0x2000 + i: b for i, b in enumerate(QWORD.to_bytes(8, "little"))}


class PushWordMemImmTests(unittest.TestCase):
    def test_push_m16_moves_rsp_by_two(self):
        # 66 FF 30: PUSH word [rax] -- rsp -= 2, only the low
        # word is read and stored (Intel SDM PUSH r/m16).
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                ins = dec(mod, [0x66, 0xFF, 0x30])
                self.assertEqual((ins.op, ins.width, ins.size),
                                 ("pushm", 2, 3))
                m = run(mod, [0x66, 0xFF, 0x30],
                        {0: 0x2000, 4: 0x1000}, MEM)
                self.assertEqual(m.regs[4], 0xFFE)
                self.assertEqual(m.memory.read(0xFFE, 2), 0xBEEF)
                self.assertNotIn(0xFF8, m.memory.mem)

    def test_push_imm8_word_moves_rsp_by_two(self):
        # 66 6A FE: PUSH word -2 -- rsp -= 2, imm8 sign-extended
        # to 16 bits only.
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                ins = dec(mod, [0x66, 0x6A, 0xFE])
                self.assertEqual((ins.op, ins.width, ins.size),
                                 ("pushi", 2, 3))
                m = run(mod, [0x66, 0x6A, 0xFE], {4: 0x1000})
                self.assertEqual(m.regs[4], 0xFFE)
                self.assertEqual(m.memory.read(0xFFE, 2), 0xFFFE)
                self.assertNotIn(0xFF8, m.memory.mem)

    def test_plain_and_rexw_push_stay_qword(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw in ([0xFF, 0x30], [0x66, 0x48, 0xFF, 0x30]):
                    m = run(mod, raw, {0: 0x2000, 4: 0x1000}, MEM)
                    self.assertEqual(m.regs[4], 0xFF8)
                    self.assertEqual(m.memory.read(0xFF8, 8), QWORD)
                for raw in ([0x6A, 0xFE], [0x66, 0x48, 0x6A, 0xFE]):
                    m = run(mod, raw, {4: 0x1000})
                    self.assertEqual(m.regs[4], 0xFF8)
                    self.assertEqual(m.memory.read(0xFF8, 8),
                                     0xFFFFFFFFFFFFFFFE)


if __name__ == "__main__":
    unittest.main()
