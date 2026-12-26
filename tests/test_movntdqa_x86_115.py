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


def run(mod, raw, memory=None, regs=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = list(regs or [0] * 16)
    m.xmm = [0] * 16
    m.memory = memory or FakeMemory()
    m.unsupported_flags = set()
    m.step(dec(mod, raw))
    return m


class MovntdqaTests(unittest.TestCase):
    def test_decode_load(self):
        ins = dec(x86_115, [0x66, 0x0F, 0x38, 0x2A, 0x08])
        self.assertEqual(ins.op, "movntdqa")
        self.assertEqual(ins.width, 16)
        self.assertEqual(ins.b[0], "m")

    def test_register_form_and_prefixless_form_refused(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x66, 0x0F, 0x38, 0x2A, 0xC1])
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x2A, 0x08])

    def test_loads_the_sixteen_bytes(self):
        blob = bytes(range(1, 17))
        memory = FakeMemory({0x2003 + i: blob[i] for i in range(16)})
        regs = [0] * 16
        regs[3] = 0x2003
        m = run(x86_115, [0x66, 0x0F, 0x38, 0x2A, 0x0B], memory, regs)
        self.assertEqual(m.xmm[1], int.from_bytes(blob, "little"))


if __name__ == "__main__":
    unittest.main()
