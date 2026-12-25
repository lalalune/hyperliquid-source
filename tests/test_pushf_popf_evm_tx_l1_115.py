import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_l1_transfer_json_115 as l1  # noqa: E402
import evm_tx_rmp_structs_115 as tx  # noqa: E402

MODULES = (l1, tx)
# CF|reserved-bit1|PF|ZF|SF|OF
ALL_FLAGS = 0x01 | 0x02 | 0x04 | 0x40 | 0x80 | 0x800


class PushfPopfTests(unittest.TestCase):
    def machine(self, mod, code):
        m = mod.Machine(None)
        va = 0x1000
        for byte in code:
            form = mod.decode(bytes([byte]) if isinstance(byte, int) else byte, va)
            m.cache[va] = form
            va += form["len"]
        return m

    def test_decode(self):
        for mod in MODULES:
            self.assertEqual(mod.decode(b"\x9c", 0x1000)["op"], 0x9C)
            self.assertEqual(mod.decode(b"\x9c", 0x1000)["len"], 1)
            self.assertEqual(mod.decode(b"\x9d", 0x1000)["op"], 0x9D)
            wide = mod.decode(b"\x66\x9c", 0x1000)
            self.assertEqual((wide["len"], wide["size"]), (2, 16))

    def test_pushf_popf_roundtrip(self):
        for mod in MODULES:
            m = self.machine(mod, [0x9C, 0x9D])
            rsp = m.regs[4]
            m.cf = m.pf = m.zf = m.sf = m.of = True
            self.assertEqual(m.step(0x1000), 0x1001)
            self.assertEqual(m.regs[4], rsp - 8)
            self.assertEqual(m.load(m.regs[4], 8), ALL_FLAGS)
            m.cf = m.pf = m.zf = m.sf = m.of = False
            self.assertEqual(m.step(0x1001), 0x1002)
            self.assertEqual(m.regs[4], rsp)
            self.assertTrue(m.cf and m.pf and m.zf and m.sf and m.of)

    def test_popf_clears_and_ignores_untracked_bits(self):
        for mod in MODULES:
            m = self.machine(mod, [0x9D])
            m.cf = m.pf = m.zf = m.sf = m.of = True
            m.push(0xFFFF_FFFF_FFFF_F000)  # no tracked status bit set
            m.step(0x1000)
            self.assertFalse(m.cf or m.pf or m.zf or m.sf or m.of)

    def test_operand_size_16_pushes_two_bytes(self):
        for mod in MODULES:
            m = self.machine(mod, [b"\x66\x9c", b"\x66\x9d"])
            rsp = m.regs[4]
            m.cf = True
            self.assertEqual(m.step(0x1000), 0x1002)
            self.assertEqual(m.regs[4], rsp - 2)
            self.assertEqual(m.load(m.regs[4], 2), 0x01 | 0x02)
            m.cf = False
            self.assertEqual(m.step(0x1002), 0x1004)
            self.assertEqual(m.regs[4], rsp)
            self.assertTrue(m.cf)


if __name__ == "__main__":
    unittest.main()
