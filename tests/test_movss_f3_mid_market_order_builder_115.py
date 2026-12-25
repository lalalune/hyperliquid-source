import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import mid_market_order_builder_115 as target  # noqa: E402


class MovssF3DecodeExecTests(unittest.TestCase):
    def make_machine(self):
        m = target.Machine.__new__(target.Machine)
        m.memory = target.Memory.__new__(target.Memory)
        m.memory.image = None
        m.memory.stack = bytearray(target.STACK_SIZE)
        m.memory.heap = bytearray(target.HEAP_SIZE)
        m.memory.stack_base = target.STACK_TOP - target.STACK_SIZE
        m.memory.fresh = (b"", b"")
        m.memory.statics = {}
        m.memory.overlay = None
        m.memory.log = []
        m.regs = [0] * 16
        m.xmm = [0] * 16
        m.cf = m.zf = m.sf = m.of = m.pf = False
        return m

    def test_f3_0f_10_and_11_decode_and_execute_4byte_movss(self):
        # F3 0F 10 07 = movss xmm0, [rdi] (4-byte load, zeros bits 127:32)
        c_load = b"\xf3\x0f\x10\x07" + b"\x90" * 16
        ins_load = target.decode(lambda va, n: c_load[va - 0x1000 : va - 0x1000 + n], 0x1000)
        self.assertEqual(ins_load.op, "movss")
        self.assertEqual(ins_load.width, 4)

        # F3 0F 11 07 = movss [rdi], xmm0 (4-byte store, must NOT overwrite bytes 4..15)
        c_store = b"\xf3\x0f\x11\x07" + b"\x90" * 16
        ins_store = target.decode(lambda va, n: c_store[va - 0x1000 : va - 0x1000 + n], 0x1000)
        self.assertEqual(ins_store.op, "movss")
        self.assertEqual(ins_store.width, 4)

        m = self.make_machine()
        addr = target.HEAP_BASE + 0x40
        m.regs[7] = addr  # rdi
        m.memory.put_bytes(addr, b"\x11\x22\x33\x44" + b"\xAA" * 12)
        m.xmm[0] = (1 << 128) - 1
        m.step(ins_load)
        self.assertEqual(m.xmm[0], 0x44332211)

        m.xmm[0] = (0xDEADBEEF << 64) | 0xCAFEBABE
        m.step(ins_store)
        self.assertEqual(m.memory.bytes_at(addr, 16), b"\xBE\xBA\xFE\xCA" + b"\xAA" * 12)

        # F3 0F 10 C1 = movss xmm0, xmm1 (reg-to-reg preserves bits 127:32 of dst)
        c_reg = b"\xf3\x0f\x10\xc1" + b"\x90" * 16
        ins_reg = target.decode(lambda va, n: c_reg[va - 0x1000 : va - 0x1000 + n], 0x1000)
        m.xmm[0] = (0x123456789ABCDEF0 << 32) | 0x11111111
        m.xmm[1] = (0xFEDCBA9876543210 << 32) | 0x22222222
        m.step(ins_reg)
        self.assertEqual(m.xmm[0], (0x123456789ABCDEF0 << 32) | 0x22222222)


if __name__ == "__main__":
    unittest.main()
