import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node115_consensus_timeout_flow as target  # noqa: E402

def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, n: data[va - 0x1000:va - 0x1000 + n]

def make():
    machine = target.Machine.__new__(target.Machine)
    machine.regs = [0] * 16
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    return machine

def make_mem():
    machine = make()
    machine.memory = target.Memory(None)
    machine.regs[target.RSP] = target.STACK_TOP
    return machine

class Crc32Tests(unittest.TestCase):
    def expected(self, crc, source, count):
        for index in range(count):
            crc ^= source >> (8 * index) & 0xFF
            for _ in range(8):
                crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
        return crc
    def test_decode_and_execute(self):
        row = target.decode(window([0xF2, 0x48, 0x0F, 0x38, 0xF1, 0xCB]), 0x1000)
        self.assertEqual((row.op, row.width, row.cc), ("crc32", 8, 8))
        self.assertEqual((row.a, row.b), (("r", target.RCX), ("r", target.RBX)))
        machine = make()
        machine.regs[target.RCX] = 0xFFFFFFFF
        machine.regs[target.RBX] = 0x34333231
        machine.step(target.decode(window([0xF2, 0x0F, 0x38, 0xF1, 0xCB]), 0x1000))
        self.assertEqual(machine.regs[target.RCX], self.expected(0xFFFFFFFF, 0x34333231, 4))
        machine.regs[target.RCX] = 0
        machine.regs[target.RBX] = 0xFF
        machine.step(target.decode(window([0xF2, 0x0F, 0x38, 0xF0, 0xCB]), 0x1000))
        self.assertEqual(machine.regs[target.RCX], self.expected(0, 0xFF, 1))
        self.assertNotEqual(machine.regs[target.RCX], 0)
if __name__ == "__main__":
    unittest.main()
