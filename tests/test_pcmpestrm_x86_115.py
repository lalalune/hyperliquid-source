import pathlib, sys, unittest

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


def text(s):
    return int.from_bytes(s + bytes(16 - len(s)), "little")


class PcmpestrmTests(unittest.TestCase):
    def machine(self, a, b):
        m = x86_115.Machine(None)
        m.xmm[1] = a
        m.xmm[2] = b
        return m

    def test_decode_forms(self):
        for opcode, op in ((0x60, "pcmpestrm"), (0x61, "pcmpestri"),
                           (0x62, "pcmpistrm"), (0x63, "pcmpistri")):
            row = dec([0x66, 0x0F, 0x3A, opcode, 0xCA, 0x0C])    # xmm1, xmm2, 0x0c
            self.assertEqual((row.op, row.size, row.target), (op, 6, 0x0C))
        row = dec([0x66, 0x0F, 0x3A, 0x61, 0x08, 0x0C])          # xmm1, [rax], 0x0c
        self.assertEqual(row.op, "pcmpestri")

    def test_aggregation_masks(self):
        # Equal ordered: needle xmm1="ell" in haystack xmm2="hello" at 1.
        m = self.machine(text(b"ell"), text(b"hello"))
        m.step(dec([0x66, 0x0F, 0x3A, 0x62, 0xCA, 0x0C]))         # pcmpistrm
        self.assertEqual(m.xmm[0], 0x0002)
        # Equal any: set xmm1="xl", string xmm2="hello" hits at 2 and 3.
        m = self.machine(text(b"xl"), text(b"hello"))
        m.step(dec([0x66, 0x0F, 0x3A, 0x62, 0xCA, 0x00]))
        self.assertEqual(m.xmm[0], 0x000C)
        self.assertTrue(m.cf and m.zf and m.sf)
        self.assertFalse(m.of or m.af or m.pf)
        # Ranges: xmm1="am" is the range a-m; "hello" hits except 'o'.
        m = self.machine(text(b"am"), text(b"hello"))
        m.step(dec([0x66, 0x0F, 0x3A, 0x62, 0xCA, 0x04]))
        self.assertEqual(m.xmm[0], 0x000F)
        # Equal each: "abc" vs "abd" differs at 2; both-invalid bits set.
        m = self.machine(text(b"abc"), text(b"abd"))
        m.step(dec([0x66, 0x0F, 0x3A, 0x62, 0xCA, 0x08]))
        self.assertEqual(m.xmm[0], 0xFFFB)
        # Byte-mask output expands each result bit to a byte.
        m.step(dec([0x66, 0x0F, 0x3A, 0x62, 0xCA, 0x48]))
        self.assertEqual(m.xmm[0], int.from_bytes(
            bytes(0xFF if i != 2 else 0 for i in range(16)), "little"))

    def test_index_and_explicit_lengths(self):
        # Negative polarity equal each returns the first difference.
        m = self.machine(text(b"abc"), text(b"abd"))
        m.regs[RCX] = 0xFFFFFFFFFFFFFFFF
        m.step(dec([0x66, 0x0F, 0x3A, 0x63, 0xCA, 0x18]))         # pcmpistri
        self.assertEqual(m.regs[RCX], 2)
        # Explicit lengths come from EAX/EDX as absolute values.
        m = self.machine(text(b"abc"), text(b"abd"))
        m.regs[RAX] = (-3) & 0xFFFFFFFF
        m.regs[RDX] = 3
        m.step(dec([0x66, 0x0F, 0x3A, 0x61, 0xCA, 0x18]))         # pcmpestri
        self.assertEqual(m.regs[RCX], 2)
        self.assertTrue(m.cf and m.zf and m.sf)
        self.assertFalse(m.of)
        # Memory source operand.
        m = self.machine(text(b"ell"), 0)
        m.memory.put_bytes(HEAP, b"hello" + bytes(11))
        m.regs[RAX] = HEAP
        m.step(dec([0x66, 0x0F, 0x3A, 0x63, 0x08, 0x0C]))         # pcmpistri xmm1, [rax]
        self.assertEqual(m.regs[RCX], 1)

    def test_word_format(self):
        m = x86_115.Machine(None)
        m.xmm[1] = 0x1111 | 0x2222 << 16
        m.xmm[2] = 0x2222 | 0x3333 << 16
        m.step(dec([0x66, 0x0F, 0x3A, 0x62, 0xCA, 0x01]))         # word equal any
        self.assertEqual(m.xmm[0], 0x0001)
        m.xmm[1] = 0x1111
        m.xmm[2] = 0x3333
        m.step(dec([0x66, 0x0F, 0x3A, 0x63, 0xCA, 0x01]))         # no match
        self.assertEqual(m.regs[RCX], 8)

    def test_refusals(self):
        for raw in ([0x0F, 0x3A, 0x60, 0xCA, 0x0C],               # no 66
                    [0xF3, 0x66, 0x0F, 0x3A, 0x60, 0xCA, 0x0C],   # F3 form
                    [0x66, 0x0F, 0x3A, 0x64, 0xCA, 0x0C]):        # opcode 64
            with self.assertRaises(x86_115.EvidenceError, msg=raw):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
