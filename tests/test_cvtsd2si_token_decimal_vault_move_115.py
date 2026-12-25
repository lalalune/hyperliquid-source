import pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import token_decimal_scaling_115 as token  # noqa: E402
import vault_move_115 as vault  # noqa: E402

def dbits(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]

class TokenCvtsd2siTests(unittest.TestCase):
    def machine(self, modrm=0xC1, wide16=False, rep=0xF2):
        m = token.Machine.__new__(token.Machine)
        data = bytearray(64); data[0] = modrm
        image = types.SimpleNamespace(data=bytes(data),
                                      fetch=lambda where: types.SimpleNamespace(size=5, va=where))
        token.cpu.Machine.__init__(m, image)
        insn = types.SimpleNamespace(modrm=0, wide16=wide16, rep=rep, rex=0x48)
        return m, insn

    def run64(self, value):
        m, insn = self.machine()
        m.xmm[1] = struct.pack("<d", value) + b"\xaa" * 8
        m.two_byte(insn, (0x0F, 0x2D), 64, 0, 0x1000)
        return m.regs[0]

    def test_rounds_to_nearest_even(self):
        self.assertEqual(self.run64(2.5), 2)
        self.assertEqual(self.run64(3.5), 4)
        self.assertEqual(self.run64(-2.5), (-2) & ((1 << 64) - 1))
        self.assertEqual(self.run64(2.6), 3)

    def test_indefinite_on_nan_and_overflow(self):
        self.assertEqual(self.run64(float("nan")), 1 << 63)
        self.assertEqual(self.run64(float("inf")), 1 << 63)
        self.assertEqual(self.run64(9.3e18), 1 << 63)

    def test_32bit_zero_extends_and_memory_source(self):
        m, insn = self.machine(modrm=0x00)  # cvtsd2si eax, [rax]
        m.set_reg(0, 0x5000)
        m.store(0x5000, 8, dbits(-1.5))
        m.two_byte(insn, (0x0F, 0x2D), 32, 0, 0x1000)
        self.assertEqual(m.regs[0], 0xFFFFFFFE)

    def test_unknown_source_and_prefix_refusals(self):
        m, insn = self.machine()
        m.xmm[1] = None
        m.two_byte(insn, (0x0F, 0x2D), 64, 0, 0x1000)
        self.assertEqual(m.known[0], 0)
        for kwargs in ({"rep": 0}, {"rep": 0xF3}, {"wide16": True}):
            m, insn = self.machine(**kwargs)
            m.xmm[1] = struct.pack("<d", 1.0) + bytes(8)
            with self.assertRaises(token.cpu.ToolError):
                m.two_byte(insn, (0x0F, 0x2D), 64, 0, 0x1000)

class VaultCvtsd2siTests(unittest.TestCase):
    def run_code(self, code, value):
        form = vault.decode(code + b"\x90" * 16, 0x1000)
        m = vault.Machine(None)
        m.xmm[1] = dbits(value)
        m.step_sse(form, 0x1000, 0x1000 + form["len"])
        return form, m.regs[0]

    def test_decode_and_round_64(self):
        form, got = self.run_code(b"\xf2\x48\x0f\x2d\xc1", 2.5)
        self.assertEqual((form["op"], form["size"], form["len"]), (0x0F2D, 64, 5))
        self.assertEqual(got, 2)
        self.assertEqual(self.run_code(b"\xf2\x48\x0f\x2d\xc1", 3.5)[1], 4)
        self.assertEqual(self.run_code(b"\xf2\x48\x0f\x2d\xc1", -2.5)[1],
                         (-2) & ((1 << 64) - 1))

    def test_32bit_and_indefinite(self):
        self.assertEqual(self.run_code(b"\xf2\x0f\x2d\xc1", -1.5)[1], 0xFFFFFFFE)
        self.assertEqual(self.run_code(b"\xf2\x0f\x2d\xc1", float("nan"))[1], 1 << 31)
        # 2147483647.6 rounds out of the signed 32-bit range.
        self.assertEqual(self.run_code(b"\xf2\x0f\x2d\xc1", 2147483647.6)[1], 1 << 31)

    def test_cvttsd2si_control_still_truncates(self):
        self.assertEqual(self.run_code(b"\xf2\x48\x0f\x2c\xc1", 2.9)[1], 2)

if __name__ == "__main__":
    unittest.main()
