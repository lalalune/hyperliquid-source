import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_nonce_admission_115 as target  # noqa: E402

def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, n: data[va - 0x1000:va - 0x1000 + n]

def make():
    machine = target.Machine.__new__(target.Machine)
    machine.regs = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    return machine

class LahfSahfTests(unittest.TestCase):
    def test_lahf_loads_ah_from_flags(self):
        row = target.decode(window([0x9F]), 0x1000)
        self.assertEqual((row.op, row.size), ("lahf", 1))
        machine = make()
        machine.sf = machine.pf = machine.cf = True
        machine.regs[target.RAX] = 0x1234
        machine.step(row)
        self.assertEqual(machine.regs[target.RAX], 0x8734)

    def test_sahf_stores_ah_to_flags_preserving_of(self):
        row = target.decode(window([0x9E]), 0x1000)
        self.assertEqual((row.op, row.size), ("sahf", 1))
        machine = make()
        machine.of = True
        machine.regs[target.RAX] = 0x4600
        machine.step(row)
        self.assertTrue(machine.zf and machine.pf)
        self.assertFalse(machine.sf or machine.cf)
        self.assertTrue(machine.of)

if __name__ == "__main__":
    unittest.main()
