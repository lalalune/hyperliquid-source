import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_action_type_matcher_115 as mod

class Img:
    def __init__(self, code): self.data = bytes(code).ljust(16, b"\x90")
    def read(self, va, n): return self.data[va:va+n]

def machine(code):
    m = mod.Machine.__new__(mod.Machine)
    m.img = Img(code); m.inp = bytes(32); m.out = bytearray(32)
    m.stack = bytearray(0x200); m.r = [0]*16; m.x = [bytes(16)]*16
    m.r[4] = mod.STACK_TOP - 8; m.flags = dict(z=0,c=0,s=0,o=0,p=0)
    m.calls = []; m.trace = []
    return m

def step(m, code):
    ins = mod.decode(m.img, 0)
    m.step(ins, ins.size)
    return ins

class PmovmskbMovdTests(unittest.TestCase):
    def test_pmovmskb_memory_form_refused(self):
        # 66 0f d7 01 pmovmskb eax, [rcx]: source is xmm register only, #UD
        with self.assertRaises(mod.Fault):
            mod.decode(Img([0x66,0x0f,0xd7,0x01]), 0)
    def test_pmovmskb_register_control(self):
        m = machine([0x66,0x0f,0xd7,0xc1])
        m.x[1] = bytes([0x80,0x00,0xff]+[0]*13)
        step(m, None)
        self.assertEqual(m.r[0], 0b101)
    def test_movq_load_rexw_reads_64(self):
        # 66 48 0f 6e c1 movq xmm0, rax
        m = machine([0x66,0x48,0x0f,0x6e,0xc1])  # movq xmm0, rcx
        m.r[1] = 0x1122334455667788; m.x[0] = b"\xff"*16
        step(m, None)
        self.assertEqual(m.x[0], (0x1122334455667788).to_bytes(8,"little")+bytes(8))
    def test_movd_load_control_reads_32(self):
        m = machine([0x66,0x0f,0x6e,0xc1])
        m.r[1] = 0x1122334455667788; m.x[0] = b"\xff"*16
        step(m, None)
        self.assertEqual(m.x[0], (0x55667788).to_bytes(4,"little")+bytes(12))
    def test_movd_store_r32(self):
        # 66 0f 7e c8 movd eax, xmm1: low dword, upper cleared
        m = machine([0x66,0x0f,0x7e,0xc8])
        m.r[0] = 0xAAAAAAAAAAAAAAAA
        m.x[1] = (0x1122334455667788).to_bytes(8,"little")+bytes(8)
        step(m, None)
        self.assertEqual(m.r[0], 0x55667788)
    def test_movq_store_rexw_r64_and_memory(self):
        m = machine([0x66,0x48,0x0f,0x7e,0xc8])  # movq rax, xmm1
        m.x[1] = (0x1122334455667788).to_bytes(8,"little")+bytes(8)
        step(m, None)
        self.assertEqual(m.r[0], 0x1122334455667788)
        m2 = machine([0x66,0x48,0x0f,0x7e,0x0a])  # movq [rdx], xmm1
        m2.r[2] = mod.OUT_BASE
        m2.x[1] = (0x1122334455667788).to_bytes(8,"little")+bytes(8)
        step(m2, None)
        self.assertEqual(bytes(m2.out[:8]), (0x1122334455667788).to_bytes(8,"little"))

if __name__ == "__main__":
    unittest.main()
