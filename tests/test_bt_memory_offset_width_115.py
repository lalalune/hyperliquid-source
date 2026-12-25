"""BT m, reg takes its signed bit offset from the operand-width part of the register."""
import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))


class Memory:
    def __init__(self, at):
        self.at = at

    def read(self, va, size):
        return int(va == self.at)


class BitOffsetTests(unittest.TestCase):
    def test_upper_register_bits_are_ignored(self):
        junk = 0x1234567800000000
        for name in ("funding_premium115", "gas_auction_price"):
            tool = importlib.import_module(name)
            for code, offset, at in (
                (b"\x0f\xa3\x08", junk | 0x48, 0x2009),
                (b"\x0f\xa3\x08", junk | 0xFFFFFFF8, 0x1FFF),
                (b"\x66\x0f\xa3\x08", junk | 0x5678FFF8, 0x1FFF),
                (b"\x48\x0f\xa3\x08", 2**64 - 8, 0x1FFF),
            ):
                raw = code + bytes(16)
                machine = tool.Machine.__new__(tool.Machine)
                machine.regs = [0x2000, offset] + [0] * 14
                machine.memory = Memory(at)
                machine.cf = False
                machine.step(tool.decode(lambda va, n: raw[va - 0x1000:va - 0x1000 + n], 0x1000))
                with self.subTest(tool=name, code=code.hex()):
                    self.assertTrue(machine.cf)


if __name__ == "__main__":
    unittest.main()
