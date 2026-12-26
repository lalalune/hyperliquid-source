import struct, sys, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_scaled_u64 as cpu
import exchange_freeze_115 as freeze
import evm_arith_opcodes_115 as arith

DEST = (1.5, -2.0, 0.0, 3.4028235e38)
SRC = (2.25, -2.0, -0.0, 3.4028235e38)
EXPECT = (3.75, -4.0, 0.0, float('inf'))  # per-lane f32 add, overflow to +inf

def pack(lanes): return struct.pack("<4f", *lanes)
def packu(lanes): return struct.pack("<4f", *lanes)

def freeze_machine(code):
    # Exact cpu.Image type is required by freeze.Machine; build one
    # without parsing an ELF and point its .text at the snippet.
    img = object.__new__(cpu.Image)
    img.data = bytes(code) + b"\x90" * 16
    img.text_va, img.text_off, img.text_size = 0x1000, 0, len(img.data)
    img.cache = {}
    m = freeze.Machine(img)
    m.case = freeze.CASES[0]
    m.pc = 0x1000
    m.flags = [True, False, True, False, True]
    return m

class ArithImage:
    def __init__(self, code): self._code = bytes(code) + b"\x90" * 16
    def code(self, va, n): return self._code[:n]

def arith_machine(code):
    m = arith.XMachine(ArithImage(code))
    m.zf, m.sf, m.cf, m.pf = True, False, True, False
    return m

class AddpsTest(unittest.TestCase):
    def test_freeze_register_and_flags(self):
        m = freeze_machine(bytes([0x0F, 0x58, 0xCA]))  # addps xmm1, xmm2
        m.xmm[1], m.xmm[2] = pack(DEST), pack(SRC)
        m.step()
        self.assertEqual(m.xmm[1], packu(EXPECT))
        self.assertEqual(m.flags, [True, False, True, False, True])

    def test_freeze_self_and_unknown(self):
        m = freeze_machine(bytes([0x0F, 0x58, 0xC9]))  # xmm1, xmm1
        m.xmm[1] = pack(DEST); m.step()
        self.assertEqual(m.xmm[1], pack((3.0, -4.0, 0.0, float('inf'))))
        m = freeze_machine(bytes([0x0F, 0x58, 0xCA]))
        m.xmm[1], m.xmm[2] = pack(DEST), None; m.step()
        self.assertIsNone(m.xmm[1])

    def test_freeze_memory_and_rex(self):
        # 44 0f 58 08 : addps xmm9, [rax]; rax = aligned stack slot
        m = freeze_machine(bytes([0x44, 0x0F, 0x58, 0x08]))
        m.set_reg(cpu.RAX, cpu.STACK)
        for j, b in enumerate(pack(SRC)): m.mem[cpu.STACK + j] = b
        m.xmm[9] = pack(DEST); m.step()
        self.assertEqual(m.xmm[9], packu(EXPECT))
        m = freeze_machine(bytes([0x0F, 0x58, 0x08]))
        m.set_reg(cpu.RAX, cpu.STACK + 4)
        m.xmm[1] = pack(DEST)
        with self.assertRaises(cpu.ToolError): m.step()

    def test_freeze_prefix_refused(self):
        for code in (bytes([0x66, 0x0F, 0x58, 0xCA]), bytes([0xF2, 0x0F, 0x58, 0xCA]),
                     bytes([0xF3, 0x0F, 0x58, 0xCA])):
            m = freeze_machine(code)
            m.xmm[1], m.xmm[2] = pack(DEST), pack(SRC)
            with self.assertRaises(cpu.ToolError): m.step()

    def test_arith_register_and_flags(self):
        m = arith_machine(bytes([0x0F, 0x58, 0xCA]))
        m.xmm[1] = int.from_bytes(pack(DEST), "little")
        m.xmm[2] = int.from_bytes(pack(SRC), "little")
        m.step(0x1000)
        self.assertEqual(m.xmm[1].to_bytes(16, "little"), packu(EXPECT))
        self.assertEqual((m.zf, m.sf, m.cf, m.pf), (True, False, True, False))

    def test_arith_memory_rex_and_unaligned(self):
        m = arith_machine(bytes([0x44, 0x0F, 0x58, 0x08]))  # xmm9, [rax]
        at = arith.base.STACK_TOP - 0x1000
        m.regs[0] = at
        m.store(at, 16, int.from_bytes(pack(SRC), "little"))
        m.xmm[9] = int.from_bytes(pack(DEST), "little")
        m.step(0x1000)
        self.assertEqual(m.xmm[9].to_bytes(16, "little"), packu(EXPECT))
        m = arith_machine(bytes([0x0F, 0x58, 0x08]))
        m.regs[0] = at + 4
        m.xmm[1] = int.from_bytes(pack(DEST), "little")
        with self.assertRaises(Exception): m.step(0x1000)

    def test_arith_prefix_refused(self):
        for code in (bytes([0x66, 0x0F, 0x58, 0xCA]), bytes([0xF2, 0x0F, 0x58, 0xCA]),
                     bytes([0xF3, 0x0F, 0x58, 0xCA])):
            m = arith_machine(code)
            m.xmm[1] = int.from_bytes(pack(DEST), "little")
            m.xmm[2] = int.from_bytes(pack(SRC), "little")
            with self.assertRaises(Exception): m.step(0x1000)

if __name__ == "__main__":
    unittest.main()
