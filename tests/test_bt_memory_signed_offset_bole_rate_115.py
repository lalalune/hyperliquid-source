import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import bole_rate115
TOOLS = (bole_rate115,)
def run(tool, code, regs=None, xmm=None):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    for reg, value in (regs or {}).items(): machine.regs[reg] = value
    for reg, value in (xmm or {}).items(): machine.xmm[reg] = value
    machine.step(row)
    return machine

class BtMemoryTests(unittest.TestCase):
    def test_bt_memory_register_signed_offset(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                blob = bytes.fromhex("0fa308").ljust(16, b"\x90")  # bt dword [rax], ecx
                row = tool.decode(lambda va, n: blob[:n], 0)
                m = tool.Machine(None)
                m.regs[0] = tool.HEAP_BASE + 16; m.regs[1] = 40
                m.memory.write(tool.HEAP_BASE + 16, 4, 0)
                m.memory.write(tool.HEAP_BASE + 21, 1, 0x01)
                m.step(row); self.assertTrue(m.cf)
                m.regs[1] = (-8) & 0xFFFFFFFF  # bit 0 of byte at [rax-1]
                m.memory.write(tool.HEAP_BASE + 15, 1, 0x01)
                m.step(row); self.assertTrue(m.cf)
                m.memory.write(tool.HEAP_BASE + 15, 1, 0x00)
                m.step(row); self.assertFalse(m.cf)
    def test_bt_register_and_immediate_forms_unchanged(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "0fa3c8", regs={0: 0b1000, 1: 3}); self.assertTrue(m.cf)
                m = run(tool, "0fa3c8", regs={0: 0b1000, 1: 35}); self.assertTrue(m.cf)  # masked for register dest
if __name__ == "__main__":
    unittest.main()
