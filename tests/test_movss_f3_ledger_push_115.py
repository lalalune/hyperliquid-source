import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import ledger_push_115 as target  # noqa: E402


class MovssF3DecodeExecTests(unittest.TestCase):
    def test_f3_0f_10_and_11_decode_and_execute_4byte_movss(self):
        # F3 0F 10 07 = movss xmm0, [rdi]; F3 0F 11 07 = movss [rdi], xmm0
        load = target.decode_one(b"\xf3\x0f\x10\x07", 0, 0x1000)
        store = target.decode_one(b"\xf3\x0f\x11\x07", 0, 0x1000)
        self.assertEqual((load.op, load.width), ("movss", 32))
        self.assertEqual((store.op, store.width), ("movss", 32))

        m = target.Machine(None, [])
        arena = m.arena(64, strict=False)
        m.regs[7] = arena.base  # rdi
        m.store(arena.base, 8, 0xAAAAAAAAAAAAAAAA)
        m.store(arena.base + 8, 8, 0xBBBBBBBBBBBBBBBB)
        m.store(arena.base, 4, 0x44332211)
        m.xmm[0] = [(1 << 64) - 1, (1 << 64) - 1]
        m.do_sse(load)
        self.assertEqual(m.xmm[0], [0x44332211, 0])  # 4-byte load zeroes bits 127:32

        m.xmm[0] = [0xDEADBEEFCAFEBABE, 0x123456789ABCDEF0]
        m.do_sse(store)
        self.assertEqual(m.load(arena.base, 4), 0xCAFEBABE)
        self.assertEqual(m.load(arena.base + 4, 4), 0xAAAAAAAA)  # bytes 4..15 untouched
        self.assertEqual(m.load(arena.base + 8, 8), 0xBBBBBBBBBBBBBBBB)

        # F3 0F 10 C1 = movss xmm0, xmm1 (reg form preserves dst bits 127:32)
        reg = target.decode_one(b"\xf3\x0f\x10\xc1", 0, 0x1000)
        m.xmm[0] = [0x1234567811111111, 0x0F0F0F0F0F0F0F0F]
        m.xmm[1] = [0x9ABCDEF022222222, 0xF0F0F0F0F0F0F0F0]
        m.do_sse(reg)
        self.assertEqual(m.xmm[0], [0x1234567822222222, 0x0F0F0F0F0F0F0F0F])


if __name__ == "__main__":
    unittest.main()
