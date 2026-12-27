import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node_runtime_env_collect as mod

class Img:
    def __init__(self, code): self.data = bytes(code).ljust(64, b"\x90"); self.cache = {}
    def read(self, va, n):
        if va < 0 or va + n > len(self.data): raise mod.EmuError("oob")
        return self.data[va:va+n]

def run(code, regs=None):
    img = Img(code)
    cpu = mod.Cpu(img)
    for r, v in (regs or {}).items(): cpu.r[r] = v
    insn = mod.decode(img, 0)
    insn.fn(cpu)
    return cpu, insn

class Opsize16Tests(unittest.TestCase):
    def test_add_r16_preserves_upper(self):
        # 66 01 c8 add ax, cx
        cpu, insn = run([0x66,0x01,0xc8], {0: 0xAAAAAAAAAAAA0001, 1: 0xFFFFFFFFFFFF0002})
        self.assertEqual(cpu.r[0], 0xAAAAAAAAAAAA0003)
        self.assertEqual(insn.n, 3)
    def test_group81_imm16_length_and_value(self):
        # 66 81 c0 34 12 add ax, 0x1234 (imm16, 5 bytes total)
        cpu, insn = run([0x66,0x81,0xc0,0x34,0x12,0x90], {0: 0xAAAAAAAAAAAA0001})
        self.assertEqual(insn.n, 5)
        self.assertEqual(cpu.r[0], 0xAAAAAAAAAAAA1235)
    def test_mov_r16_and_b8_imm16(self):
        # 66 89 c8 mov ax, cx
        cpu, _ = run([0x66,0x89,0xc8], {0: 0xAAAAAAAAAAAA0000, 1: 0x123456788000BEEF})
        self.assertEqual(cpu.r[0], 0xAAAAAAAAAAAABEEF)
        # 66 b8 34 12 mov ax, 0x1234
        cpu2, insn2 = run([0x66,0xb8,0x34,0x12,0x90], {0: 0xAAAAAAAAAAAA0000})
        self.assertEqual(insn2.n, 4)
        self.assertEqual(cpu2.r[0], 0xAAAAAAAAAAAA1234)
    def test_c7_imm16(self):
        # 66 c7 c0 34 12 mov ax, 0x1234
        cpu, insn = run([0x66,0xc7,0xc0,0x34,0x12,0x90], {0: 0xAAAAAAAAAAAA0000})
        self.assertEqual(insn.n, 5)
        self.assertEqual(cpu.r[0], 0xAAAAAAAAAAAA1234)
    def test_rexw_wins_over_66_control(self):
        # 66 48 01 c8 add rax, rcx
        cpu, _ = run([0x66,0x48,0x01,0xc8], {0: 1, 1: 2})
        self.assertEqual(cpu.r[0], 3)
    def test_plain_r32_control(self):
        cpu, _ = run([0x01,0xc8], {0: 0xAAAAAAAA00000001, 1: 2})
        self.assertEqual(cpu.r[0], 3)

if __name__ == "__main__":
    unittest.main()
