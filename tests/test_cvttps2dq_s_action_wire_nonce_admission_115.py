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
    machine.xmm = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    machine.df = False
    return machine

def make_mem():
    machine = make()
    machine.memory = target.Memory(None)
    machine.regs[target.RSP] = target.STACK_TOP
    return machine

class Cvttps2dqTests(unittest.TestCase):
    def test_truncates_each_lane(self):
        import struct
        machine = make()
        lanes = [1.9, -2.9, 0.5, -0.5]
        machine.xmm[2] = sum(
            struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
            for i, v in enumerate(lanes))
        row = target.decode(
            window([0xF3, 0x0F, 0x5B, 0xCA]), 0x1000)
        self.assertEqual(row.op, "cvttps2dq")
        machine.step(row)
        got = [(machine.xmm[1] >> (32 * i)) & 0xFFFFFFFF
               for i in range(4)]
        self.assertEqual(got, [1, 0xFFFFFFFE, 0, 0])

    def test_invalid_lanes_give_indefinite(self):
        import struct
        machine = make()
        lanes = [float("nan"), float("inf"), 3.0e9, -3.0e9]
        machine.xmm[2] = sum(
            struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
            for i, v in enumerate(lanes))
        machine.step(target.decode(
            window([0xF3, 0x0F, 0x5B, 0xCA]), 0x1000))
        self.assertEqual(machine.xmm[1],
                         0x80000000800000008000000080000000)

if __name__ == "__main__":
    unittest.main()
