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


class ClzeroTests(unittest.TestCase):
    def test_decode_and_step(self):
        row = dec([0x0F, 0x01, 0xFC])
        self.assertEqual((row.op, row.size), ("clzero", 3))
        m = x86_115.Machine(None)
        m.memory.put_bytes(HEAP, bytes([0x5A]) * 128)
        m.regs[RAX] = HEAP + 10
        m.cf = True
        m.step(dec([0x0F, 0x01, 0xFC]))                    # clzero rax
        self.assertEqual(m.memory.bytes_at(HEAP, 64), bytes(64))
        self.assertEqual(m.memory.bytes_at(HEAP + 64, 64), bytes([0x5A]) * 64)
        self.assertTrue(m.cf)                              # flags untouched

    def test_refusals(self):
        with self.assertRaises(x86_115.EvidenceError):
            dec([0xF3, 0x0F, 0x01, 0xFC])


if __name__ == "__main__":
    unittest.main()
