import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import bole_index_writer_115 as target  # noqa: E402

def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, n: data[va - 0x1000:va - 0x1000 + n]

def make():
    machine = target.Machine.__new__(target.Machine)
    machine.regs = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    return machine

class BswapTests(unittest.TestCase):
    def test_decode_and_execute(self):
        row = target.decode(window([0x48, 0x0F, 0xCB]), 0x1000)
        self.assertEqual((row.op, row.width, row.a), ("bswap", 8, ("r", target.RBX)))
        row = target.decode(window([0x0F, 0xC8]), 0x1000)
        self.assertEqual((row.op, row.width, row.a), ("bswap", 4, ("r", target.RAX)))
        machine = make()
        machine.regs[target.RBX] = 0x0102030405060708
        machine.step(target.decode(window([0x48, 0x0F, 0xCB]), 0x1000))
        self.assertEqual(machine.regs[target.RBX], 0x0807060504030201)
        machine.regs[target.RAX] = 0x1122334455667788
        machine.step(target.decode(window([0x0F, 0xC8]), 0x1000))
        self.assertEqual(machine.regs[target.RAX] & 0xFFFFFFFF, 0x88776655)
if __name__ == "__main__":
    unittest.main()
