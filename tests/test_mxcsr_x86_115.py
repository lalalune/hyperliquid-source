import pathlib, struct, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def dec(raw):
    return x86_115.decode(window(raw), 0)


RAX, RCX, RDX, RBX, RSP = 0, 1, 2, 3, 4
HEAP = x86_115.HEAP_BASE


class MxcsrTests(unittest.TestCase):
    def test_decode_and_step(self):
        self.assertEqual(dec([0x0F, 0xAE, 0x10]).op, "ldmxcsr")
        self.assertEqual(dec([0x0F, 0xAE, 0x18]).op, "stmxcsr")
        m = x86_115.Machine(None)
        m.regs[RAX] = HEAP
        m.memory.write(HEAP, 4, 0xFFFFFFFF)
        m.step(dec([0x0F, 0xAE, 0x18]))                    # stmxcsr [rax]
        self.assertEqual(m.memory.read(HEAP, 4), 0x1F80)   # power-on default
        m.memory.write(HEAP, 4, 0x7F80)
        m.step(dec([0x0F, 0xAE, 0x10]))                    # ldmxcsr [rax]
        m.memory.write(HEAP, 4, 0)
        m.step(dec([0x0F, 0xAE, 0x18]))                    # stmxcsr [rax]
        self.assertEqual(m.memory.read(HEAP, 4), 0x7F80)
        m.memory.write(HEAP, 4, 0x00011F80)                # reserved bit set
        with self.assertRaises(x86_115.Halt):
            m.step(dec([0x0F, 0xAE, 0x10]))

    def test_refusals(self):
        for raw in ([0x0F, 0xAE, 0xD0], [0x66, 0x0F, 0xAE, 0x10]):
            with self.assertRaises(x86_115.EvidenceError, msg=raw):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
