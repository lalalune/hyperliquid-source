import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_scaled_u64 as cpu

class StubImage:
    def __init__(self, raw): self.data = bytes(raw) + bytes(32)
    def fetch(self, va): return cpu.decode(self.data, va, va)
    def read_only(self, va): return None

def machine(raw, regs=None):
    m = cpu.Machine(StubImage(raw))
    for r, v in (regs or {}).items(): m.set_reg(r, v)
    return m

class AddrSizeSegmentTests(unittest.TestCase):
    def test_addr32_truncates_effective_address(self):
        # 67 8b 01 mov eax, [ecx]: EA wraps to 32 bits
        m = machine([0x67,0x8b,0x01], {cpu.RCX: 0x1_0000_5000})
        m.store(0x5000, 4, 0xDEADBEEF)
        m.step()
        self.assertEqual(m.get(cpu.RAX, 32), 0xDEADBEEF)
    def test_addr32_disp32_absolute_not_rip(self):
        # 67 8b 04 25 00 50 00 00 mov eax, [0x5000] (SIB no base)
        m = machine([0x67,0x8b,0x04,0x25,0x00,0x50,0x00,0x00])
        m.store(0x5000, 4, 0x12345678)
        m.step()
        self.assertEqual(m.get(cpu.RAX, 32), 0x12345678)
    def test_fs_segment_memory_refused(self):
        # 64 8b 01 mov eax, fs:[rcx] is not [rcx]
        m = machine([0x64,0x8b,0x01], {cpu.RCX: 0x5000})
        m.store(0x5000, 4, 0xDEADBEEF)
        with self.assertRaises(cpu.ToolError):
            m.step()
    def test_gs_segment_memory_refused(self):
        m = machine([0x65,0x8b,0x01], {cpu.RCX: 0x5000})
        with self.assertRaises(cpu.ToolError):
            m.step()
    def test_plain_address_control(self):
        m = machine([0x8b,0x01], {cpu.RCX: 0x5000})
        m.store(0x5000, 4, 0xDEADBEEF)
        m.step()
        self.assertEqual(m.get(cpu.RAX, 32), 0xDEADBEEF)
    def test_moffs_addr32_length(self):
        # 67 a1 <addr32> mov eax, moffs32 is 6 bytes, not 10
        insn = cpu.decode(bytes([0x67,0xa1,0x00,0x50,0x00,0x00])+bytes(8), 0, 0)
        self.assertEqual(insn.size, 6)

if __name__ == "__main__":
    unittest.main()
