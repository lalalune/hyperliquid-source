import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node_runtime_env_collect as mod

class Img:
    def __init__(self, code): self.data = bytes(code).ljust(64, b"\x90"); self.cache = {}
    def read(self, va, n):
        if va < 0 or va + n > len(self.data): raise mod.EmuError("oob")
        return self.data[va:va+n]

def run(code, regs=None, mem=None):
    img = Img(code)
    cpu = mod.Cpu(img)
    for r, v in (regs or {}).items(): cpu.r[r] = v
    for addr, val in (mem or {}).items(): cpu.mem.put(addr, val, 16)
    insn = mod.decode(img, 0)
    insn.fn(cpu)
    return cpu, insn

VAL = 0x112233445566778899aabbccddeeff00

class MovupdRetwTests(unittest.TestCase):
    def test_movupd_unaligned_load_refused(self):
        # 66 0f 10 01 movupd xmm0, [rcx] with rcx unaligned: #GP
        with self.assertRaises(mod.EmuError):
            run([0x66,0x0f,0x10,0x01], {1: 0x5001}, {0x5000: VAL})
    def test_movupd_unaligned_store_refused(self):
        with self.assertRaises(mod.EmuError):
            run([0x66,0x0f,0x11,0x01], {1: 0x5008}, {0x5000: VAL})
    def test_movupd_aligned_control(self):
        cpu, _ = run([0x66,0x0f,0x10,0x01], {1: 0x5000}, {0x5000: VAL})
        self.assertEqual(cpu.x[0], VAL)
    def test_movups_unaligned_control(self):
        cpu, _ = run([0x0f,0x10,0x01], {1: 0x5001}, {0x5000: VAL})
        self.assertEqual(cpu.x[0], (VAL >> 8) & ((1 << 128) - 1))
    def test_retw_refused(self):
        # 66 c3 retw is not the plain 64-bit ret
        img = Img([0x66,0xc3])
        with self.assertRaises(mod.EmuError):
            mod.decode(img, 0)
    def test_plain_ret_control(self):
        cpu, insn = run([0xc3], {4: 0x8000}, {0x8000: 0x401000})
        self.assertEqual(cpu.pc, 0x401000)
        self.assertEqual(cpu.r[4], 0x8008)

if __name__ == "__main__":
    unittest.main()
