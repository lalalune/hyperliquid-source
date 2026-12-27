import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_scaled_u64 as cpu

class StubImage:
    def __init__(self, raw): self.data = bytes(raw) + bytes(32)
    def fetch(self, va): return cpu.decode(self.data, va, va)
    def read_only(self, va): return None

def machine(raw, regs=None, xmm=None):
    m = cpu.Machine(StubImage(raw))
    for r, v in (regs or {}).items(): m.set_reg(r, v)
    for r, v in (xmm or {}).items(): m.xmm[r] = v
    return m

class VexLockTests(unittest.TestCase):
    def test_vmovups_register(self):
        # c5 f8 10 c1 vmovups xmm0, xmm1
        m = machine([0xc5,0xf8,0x10,0xc1], xmm={1: bytes(range(16))})
        m.step()
        self.assertEqual(m.xmm[0], bytes(range(16)))
    def test_vmovdqa_register(self):
        # c5 f9 6f c1 vmovdqa xmm0, xmm1 (pp=66)
        m = machine([0xc5,0xf9,0x6f,0xc1], xmm={1: b"\x5a"*16})
        m.step()
        self.assertEqual(m.xmm[0], b"\x5a"*16)
    def test_vzeroupper_noop(self):
        m = machine([0xc5,0xf8,0x77], xmm={0: b"\x11"*16})
        m.step()
        self.assertEqual(m.xmm[0], b"\x11"*16)
    def test_vex256_refused(self):
        # c5 fc 10 c1 vmovups ymm0, ymm1: 256-bit form not modelled
        m = machine([0xc5,0xfc,0x10,0xc1], xmm={1: bytes(16)})
        with self.assertRaises(cpu.ToolError):
            m.step()
    def test_vex_invalid_opcode_refused(self):
        # c5 f8 af c1: no VEX encoding of 0f af (imul); must not run as legacy
        m = machine([0xc5,0xf8,0xaf,0xc1], regs={cpu.RAX: 3, cpu.RCX: 4})
        with self.assertRaises(cpu.ToolError):
            m.step()
    def test_lock_register_forms_refused(self):
        # f0 89 c8 lock mov eax, ecx / f0 01 c8 lock add eax, ecx: #UD
        for code in ([0xf0,0x89,0xc8], [0xf0,0x01,0xc8], [0xf0,0x90]):
            m = machine(code, regs={cpu.RAX: 1, cpu.RCX: 2})
            with self.assertRaises(cpu.ToolError):
                m.step()
    def test_lock_memory_add_control(self):
        # f0 01 01 lock add [rcx], eax
        m = machine([0xf0,0x01,0x01], regs={cpu.RAX: 5, cpu.RCX: 0x5000})
        m.store(0x5000, 4, 7)
        m.step()
        self.assertEqual(m.load(0x5000, 4), 12)
    def test_plain_mov_control(self):
        m = machine([0x89,0xc8], regs={cpu.RCX: 9})
        m.step()
        self.assertEqual(m.get(cpu.RAX, 32), 9)

if __name__ == "__main__":
    unittest.main()
