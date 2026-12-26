import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import open_order_threshold_115 as oo  # noqa: E402
import rmp_map_pairs_115 as rp  # noqa: E402

# PUNPCKLDQ xmm1, xmm0/m128 = 66 0F 62 C8 / 66 0F 62 08 ([rax]).
# Interleaves the low two dwords: dst = [a0, b0, a1, b1]; flags untouched.
A = 0x33333333_44444444_11111111_22222222  # dwords low->high: 22222222 11111111 44444444 33333333
B = 0x99999999_88888888_77777777_66666666
WANT = 0x77777777_11111111_66666666_22222222


class PunpckldqOpenOrder(unittest.TestCase):
    def run_ins(self, code, setup):
        ins = oo.decode_one(bytes.fromhex(code) + bytes(16), 0, 0x1000)
        self.assertEqual(ins.op, "punpckldq")
        m = oo.Machine(None, [ins])
        setup(m)
        m.cf = m.zf = True
        m.do_sse(ins)
        self.assertTrue(m.cf and m.zf)  # flags untouched
        return m

    def test_register(self):
        def setup(m):
            m.setx(("x", 1), A)
            m.setx(("x", 0), B)
        m = self.run_ins("660f62c8", setup)
        self.assertEqual(m.x128(("x", 1)), WANT)

    def test_memory_and_rex_r(self):
        # 66 44 0f 62 08 = punpckldq xmm9, [rax]
        def setup(m):
            arena = m.arena(0x100, strict=False)
            m.regs[0] = arena.base
            m.store(arena.base, 8, B & ((1 << 64) - 1))
            m.store(arena.base + 8, 8, B >> 64)
            m.setx(("x", 9), A)
        m = self.run_ins("66440f6208", setup)
        self.assertEqual(m.x128(("x", 9)), WANT)

    def test_bare_mmx_refused(self):
        with self.assertRaises(oo.EvidenceError):
            oo.decode_one(bytes.fromhex("0f62c8") + bytes(16), 0, 0x1000)


class FakeImage:
    def __init__(self, code):
        self.data = code + bytes(32)

    def code(self, va, n):
        return self.data[va - 0x1000:va - 0x1000 + n]


class PunpckldqRmpMapPairs(unittest.TestCase):
    def machine(self, code):
        return rp.Machine(FakeImage(bytes.fromhex(code)))

    def test_register(self):
        m = self.machine("660f62c8c3")
        m.xmm[1], m.xmm[0] = A, B
        m.zf = m.cf = True
        m.run(0x1000)
        self.assertEqual(m.xmm[1], WANT)
        self.assertTrue(m.zf and m.cf)  # flags untouched

    def test_memory_and_rex_r(self):
        # 66 44 0f 62 08 c3 = punpckldq xmm9, [rax] ; ret
        m = self.machine("66440f6208c3")
        m.add_region(0x2000_0000, 0x100)
        m.store(0x2000_0000, 16, B)
        m.regs[0] = 0x2000_0000
        m.xmm[9] = A
        m.run(0x1000)
        self.assertEqual(m.xmm[9], WANT)

    def test_unaligned_memory_faults(self):
        m = self.machine("660f6208c3")
        m.add_region(0x2000_0000, 0x100)
        m.regs[0] = 0x2000_0008
        with self.assertRaises(rp.ToolError):
            m.run(0x1000)

    def test_decode_and_bare_mmx_refused(self):
        form = rp.decode(bytes.fromhex("660f62c8") + bytes(16), 0x1000)
        self.assertEqual((form["op"], form["reg"], form["len"]), (0x0F62, 1, 4))
        for code in ("0f62c8c3", "f3660f62c8c3", "f2660f62c8c3"):
            m = self.machine(code)
            with self.assertRaises(rp.ToolError, msg=code):
                m.run(0x1000)


if __name__ == "__main__":
    unittest.main()
