import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class LddquTests(unittest.TestCase):
    def test_decode_and_load_unaligned(self):
        # F2 0F F0 03: lddqu xmm0, [rbx]
        row = x86_115.decode(window([0xF2, 0x0F, 0xF0, 0x03]), 0)
        self.assertEqual((row.op, row.width, row.size), ("movx", 16, 4))
        machine = x86_115.Machine(None)
        addr = x86_115.HEAP_BASE + 1
        value = 0x0123456789ABCDEFFEDCBA9876543210
        machine.memory.write(addr, 16, value)
        machine.regs[x86_115.RBX] = addr
        machine.step(row)
        self.assertEqual(machine.xmm[0], value)

    def test_register_form_refused(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xF2, 0x0F, 0xF0, 0xC3]), 0)

    def test_missing_f2_refused(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x0F, 0xF0, 0x03]), 0)


if __name__ == "__main__":
    unittest.main()
