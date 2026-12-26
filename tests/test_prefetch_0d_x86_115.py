import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115

def decode(data):
    return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)

def run_op(data, left, right):
    machine = x86_115.Machine(None)
    machine.xmm[0] = left
    machine.xmm[1] = right
    machine.step(decode(data))
    return machine.xmm[0]


class Prefetch0dTests(unittest.TestCase):
    """0F 0D PREFETCH (/0) and PREFETCHW (/1) were undecodable,
    although the 0F 18 PREFETCHNTA/T0/T1/T2 hints decode as no-ops."""

    def test_prefetch_and_prefetchw_are_hints(self):
        for reg in (0, 1):
            machine = x86_115.Machine(None)
            machine.regs[0] = 0x1234
            row = decode(bytes([0x0F, 0x0D, reg << 3]))  # [rax]
            machine.step(row)
            self.assertEqual(machine.regs[0], 0x1234)
            self.assertEqual(row.size, 3)

    def test_register_operand_refused(self):
        for reg in (0, 1):
            with self.assertRaises(x86_115.EvidenceError):
                decode(bytes([0x0F, 0x0D, 0xC0 | reg << 3]))

if __name__ == "__main__":
    unittest.main()
