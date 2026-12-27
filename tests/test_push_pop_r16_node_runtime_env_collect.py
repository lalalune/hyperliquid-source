import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node_runtime_env_collect as env  # noqa: E402


class FakeImg:
    def __init__(self, code):
        self.code = bytes(code).ljust(64, b"\x90")
        self.cache = {}

    def read(self, va, n):
        return self.code[va:va + n].ljust(n, b"\x00")


def run(code, regs, mem=None):
    img = FakeImg(code)
    ins = env.decode(img, 0)
    cpu = env.Cpu.__new__(env.Cpu)
    cpu.image = img
    cpu.mem = env.Memory(img)
    cpu.r, cpu.x = [0] * 16, [0] * 16
    cpu.cf = cpu.zf = cpu.sf = cpu.of = cpu.pf = False
    cpu.pc, cpu.heap, cpu.alloc_count, cpu.alloc_fail = 0, 0, 0, set()
    cpu.events, cpu.steps, cpu.sizes = [], 0, {}
    for i, v in regs.items():
        cpu.r[i] = v
    if mem:
        for addr, blob in mem.items():
            cpu.mem.write(addr, blob)
    ins.fn(cpu)
    return ins, cpu


class PushPopR16Tests(unittest.TestCase):
    def test_push_r16_moves_rsp_by_two(self):
        ins, cpu = run([0x66, 0x50], {0: 0x1122334455661234, 4: 0x10000})
        self.assertEqual(ins.n, 2)
        self.assertEqual(cpu.r[4], 0xFFFE)
        self.assertEqual(cpu.mem.u(0xFFFE, 2), 0x1234)

    def test_pop_r16_moves_rsp_by_two_and_preserves_upper(self):
        ins, cpu = run([0x66, 0x58], {0: 0xAAAAAAAAAAAAAAAA, 4: 0xFFFE},
                       mem={0xFFFE: b"\x34\x12"})
        self.assertEqual(cpu.r[4], 0x10000)
        self.assertEqual(cpu.r[0], 0xAAAAAAAAAAAA1234)

    def test_push_pop_sp_r16_ordering(self):
        # push sp stores the pre-decrement value.
        _, cpu = run([0x66, 0x54], {4: 0x10000})
        self.assertEqual(cpu.r[4], 0xFFFE)
        self.assertEqual(cpu.mem.u(0xFFFE, 2), 0x10000 & 0xFFFF)
        # pop sp: loaded low 16 bits win, upper bits preserved.
        _, cpu = run([0x66, 0x5c], {4: 0xAAAAAAAAAAAA0FFE},
                     mem={0xAAAAAAAAAAAA0FFE: b"\x34\x12"})
        self.assertEqual(cpu.r[4], 0xAAAAAAAAAAAA1234)

    def test_push_pop_r64_unchanged(self):
        _, cpu = run([0x50], {0: 0x1122334455667788, 4: 0x10000})
        self.assertEqual(cpu.r[4], 0xFFF8)
        self.assertEqual(cpu.mem.u(0xFFF8, 8), 0x1122334455667788)
        _, cpu = run([0x58], {4: 0xFFF8}, mem={0xFFF8: (0x1122334455667788).to_bytes(8, "little")})
        self.assertEqual(cpu.r[4], 0x10000)
        self.assertEqual(cpu.r[0], 0x1122334455667788)

    def test_rexw_wins_over_66(self):
        _, cpu = run([0x66, 0x48, 0x50], {0: 0x1122334455667788, 4: 0x10000})
        self.assertEqual(cpu.r[4], 0xFFF8)
        self.assertEqual(cpu.mem.u(0xFFF8, 8), 0x1122334455667788)


if __name__ == "__main__":
    unittest.main()
