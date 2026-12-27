import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_scaled_u64 as M  # noqa: E402


class StubImage:
    def __init__(self, raw):
        self.data = bytes(raw) + bytes(16)

    def fetch(self, va):
        return M.decode(self.data, va, va)

    def read_only(self, va):
        return None


def machine(raw, rax=0, rsp=0x1000, mem=None):
    m = M.Machine(StubImage(raw))
    m.set_reg(M.RAX, rax)
    m.set_reg(M.RSP, rsp)
    if mem:
        m.mem.update(mem)
    m.step()
    return m


def qword(m, at):
    return int.from_bytes(bytes(m.mem[at + i] for i in range(8)), "little")


class PushPopRspTests(unittest.TestCase):
    def test_push_rsp_stores_pre_decrement_value(self):
        m = machine([0x54], rsp=0x1000)  # push rsp
        self.assertEqual(m.regs[M.RSP], 0xFF8)
        self.assertEqual(qword(m, 0xFF8), 0x1000)

    def test_push_sp_stores_pre_decrement_value(self):
        m = machine([0x66, 0x54], rsp=0x10000)  # push sp
        self.assertEqual(m.regs[M.RSP], 0xFFFE)
        self.assertEqual(m.mem[0xFFFE], 0x00)
        self.assertEqual(m.mem[0xFFFF], 0x00)

    def test_pop_rsp_loaded_value_wins(self):
        mem = {0xFF8 + i: b for i, b in enumerate(
            (0x1122334455667788).to_bytes(8, "little"))}
        m = machine([0x5C], rsp=0xFF8, mem=mem)  # pop rsp
        self.assertEqual(m.regs[M.RSP], 0x1122334455667788)

    def test_pop_sp_loaded_value_wins(self):
        m = machine([0x66, 0x5C], rsp=0xAAAAAAAAAAAA0FFE,
                    mem={0xAAAAAAAAAAAA0FFE: 0x34,
                         0xAAAAAAAAAAAA0FFF: 0x12})  # pop sp
        self.assertEqual(m.regs[M.RSP], 0xAAAAAAAAAAAA1234)

    def test_push_pop_rax_unchanged(self):
        m = machine([0x50], rax=0x1122334455667788)
        self.assertEqual(m.regs[M.RSP], 0xFF8)
        self.assertEqual(qword(m, 0xFF8), 0x1122334455667788)
        mem = {0xFF8 + i: b for i, b in enumerate(
            (0x1122334455667788).to_bytes(8, "little"))}
        m = machine([0x58], rsp=0xFF8, mem=mem)
        self.assertEqual(m.regs[M.RSP], 0x1000)
        self.assertEqual(m.regs[M.RAX], 0x1122334455667788)


if __name__ == "__main__":
    unittest.main()
