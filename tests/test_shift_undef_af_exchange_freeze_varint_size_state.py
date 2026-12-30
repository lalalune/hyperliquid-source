import hashlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import exchange_freeze_115 as freeze
import varint_size_state_115 as varint

class ShiftUndefAf(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = freeze.TARGET.read_bytes()
        assert hashlib.sha256(data).hexdigest() == freeze.SHA == varint.SHA
        cls.image = freeze.cpu.Image(data)
    def check(self, mod):
        m = mod.Machine(self.image)
        self.assertIs(m.af, False)
        m.alu(0, 0x0F, 0x01, 64); self.assertIs(m.af, True)    # add defines AF
        m.shift(4, 0x1234, 1, 64); self.assertIsNone(m.af)     # SHL poisons AF
        m.alu(5, 0x10, 0x01, 64); self.assertIs(m.af, True)    # sub defines AF
        m.shift(5, 0x1234, 2, 64); self.assertIsNone(m.af)     # SHR poisons AF
        m.flags[0] = True; m.alu(2, 0x0F, 0x00, 64); self.assertIs(m.af, True)   # adc carry-in
        m.shift(7, 0x1234, 1, 64); self.assertIsNone(m.af)     # SAR poisons AF
        m.flags[0] = True; m.alu(3, 0x10, 0x0F, 64); self.assertIs(m.af, True)   # sbb borrow-in
        m.shift(4, 0x1234, 0, 64); self.assertIs(m.af, True)   # zero count keeps flags
        m.alu(7, 0x10, 0x01, 64); self.assertIs(m.af, True)    # cmp defines AF
        for kind in (1, 4, 6):   # or/and/xor poison AF
            m.alu(0, 0x0F, 0x01, 64); self.assertIs(m.af, True)
            m.alu(kind, 0xFF, 0x0F, 64); self.assertIsNone(m.af)
        return m
    def test_freeze(self):
        m = self.check(freeze)
        m.shift(1, 0x1234, 3, 64); self.assertIsNone(m.af)     # ROR poisons AF
    def test_varint(self):
        self.check(varint)

if __name__ == "__main__":
    unittest.main()
