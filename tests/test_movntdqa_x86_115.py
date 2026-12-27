import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


class FakeMemory:
    def __init__(self):
        self.mem = {}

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


def run(mod, raw, xmm):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16
    m.xmm = [0] * 16
    m.memory = FakeMemory()
    m.unsupported_flags = set(["stale"])
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
    for index, value in xmm.items():
        m.xmm[index] = value
    m.step(dec(mod, raw))
    return m


def pack(lanes, size):
    return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, v in enumerate(lanes))


MOVNTDQA = [0x66, 0x0F, 0x38, 0x2A, 0x01]   # movntdqa xmm0, [rcx]
MOVNTDQA_REG = [0x66, 0x0F, 0x38, 0x2A, 0xC1]   # reg form is invalid


def run_mem(mod, raw, mem):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16
    m.xmm = [0] * 16
    memory = FakeMemory()
    memory.mem = dict(mem)
    m.memory = memory
    m.unsupported_flags = set()
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
    m.step(dec(mod, raw))
    return m


class MovntdqaTests(unittest.TestCase):
    def test_decode(self):
        ins = dec(x86_115, MOVNTDQA)
        self.assertEqual((ins.op, ins.width), ("movntdqa", 16))

    def test_requires_66_prefix(self):
        with self.assertRaises(Exception):
            dec(x86_115, [0x0F, 0x38, 0x2A, 0x01])

    def test_register_form_is_refused(self):
        with self.assertRaises(Exception):
            dec(x86_115, MOVNTDQA_REG)

    def test_loads_sixteen_bytes_from_memory(self):
        data = bytes(range(0x30, 0x40))
        m = run_mem(x86_115, MOVNTDQA, {i: byte for i, byte in enumerate(data)})
        self.assertEqual(m.xmm[0].to_bytes(16, "little"), data)


if __name__ == "__main__":
    unittest.main()
