import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


class FakeMemory:
    def __init__(self, seed=None):
        self.mem = dict(seed or {})

    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF

    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

    def bytes_at(self, addr, count):
        return bytes(self.mem.get(addr + i, 0) for i in range(count))


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def machine(mod, raw, memory, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = list(regs or [0] * 16)
    m.xmm = [0] * 16
    m.memory = memory
    m.unsupported_flags = set()
    m.step(dec(mod, raw))
    return m


class LddquTests(unittest.TestCase):
    def test_decode_load(self):
        ins = dec(x86_115, [0xF2, 0x0F, 0xF0, 0x08])
        self.assertEqual(ins.op, "lddqu")
        self.assertEqual(ins.width, 16)
        self.assertEqual(ins.a, ("x", 1))
        self.assertEqual(ins.b[0], "m")

    def test_register_form_is_refused(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0xF2, 0x0F, 0xF0, 0xC1])

    def test_loads_sixteen_unaligned_bytes(self):
        # the m128 at 0x1003 is not 16-byte aligned; lddqu must not care
        # modrm 0x0B = mod 00, reg 1 (xmm1), rm 3 (rbx); rbx holds the
        # unaligned address
        blob = bytes(range(1, 20))
        memory = FakeMemory({0x1003 + i: blob[i] for i in range(16)})
        regs = [0] * 16
        regs[3] = 0x1003
        m = machine(x86_115, [0xF2, 0x0F, 0xF0, 0x0B], memory, regs)
        self.assertEqual(m.xmm[1], int.from_bytes(blob[:16], "little"))

    def test_unprefixed_f0_is_not_lddqu(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0xF0, 0x08])


if __name__ == "__main__":
    unittest.main()
