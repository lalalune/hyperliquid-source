import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(raw, xmm0=0, xmm1=0, regs=None, xmm2=0):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.xmm[2] = xmm2
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def lanes(*values):
    # values are dwords low-to-high
    return sum(value << (32 * index)
               for index, value in enumerate(values))


def packed(text):
    return int.from_bytes(text + bytes(16 - len(text)), "little")


class PcmpstrTests(unittest.TestCase):
    def test_pcmpestri_equal_each(self):
        # 66 0f 3a 61 c1 08: pcmpestri xmm0, xmm1, equal-each
        # unsigned bytes; "hello" vs "hallo", lengths 5 and 5.
        # Bit 1 differs, both-invalid tail bits force true.
        got = run([0x66, 0x0F, 0x3A, 0x61, 0xC1, 0x08],
                  packed(b"hello"), packed(b"hallo"),
                  regs={0: 5, 2: 5})
        self.assertEqual(got.regs[1], 0)
        self.assertTrue(got.cf and got.zf and got.sf and got.of)
        # Masked-negative polarity (imm8 0x38) inverts only the
        # valid-length bits, so the first set bit is index 1.
        got = run([0x66, 0x0F, 0x3A, 0x61, 0xC1, 0x38],
                  packed(b"hello"), packed(b"hallo"),
                  regs={0: 5, 2: 5})
        self.assertEqual(got.regs[1], 1)
        self.assertFalse(got.of)

    def test_pcmpistri_equal_any_and_ordered(self):
        # 66 0f 3a 63 c1 00: equal-any finds 'e' of the set
        # "aeiou" at index 4 of "xyz e".
        got = run([0x66, 0x0F, 0x3A, 0x63, 0xC1, 0x00],
                  packed(b"aeiou\0"), packed(b"xyz e\0"))
        self.assertEqual(got.regs[1], 4)
        self.assertTrue(got.cf and got.zf and got.sf)
        self.assertFalse(got.of)
        # imm8 0x0c: equal-ordered finds substring "ell" in
        # "hello" at index 1.
        got = run([0x66, 0x0F, 0x3A, 0x63, 0xC1, 0x0C],
                  packed(b"ell\0"), packed(b"hello\0"))
        self.assertEqual(got.regs[1], 1)

    def test_pcmpestrm_ranges(self):
        # 66 0f 3a 60 c1 04: ranges [a-z] and [0-9] against
        # "aZ9!" returns the bit mask 0b101 in XMM0.
        got = run([0x66, 0x0F, 0x3A, 0x60, 0xC1, 0x04],
                  packed(b"az09"), packed(b"aZ9!"),
                  regs={0: 4, 2: 4})
        self.assertEqual(got.xmm[0], 0b101)
        self.assertTrue(got.cf and got.of)

    def test_pcmpistrm_word_mask(self):
        # 66 0f 3a 62 c1 79: unsigned words, equal-each,
        # masked-negative polarity, word-mask output. Words
        # [1,2,3] vs [1,9,3] differ only at index 1; the
        # both-invalid tail words stay set.
        def words(*values):
            return sum(value << (16 * i)
                       for i, value in enumerate(values))
        got = run([0x66, 0x0F, 0x3A, 0x62, 0xC1, 0x79],
                  words(1, 2, 3), words(1, 9, 3))
        self.assertEqual(got.xmm[0],
                         0xFFFF << 16 | ((1 << 80) - 1) << 48)
        self.assertTrue(got.cf and got.zf and got.sf)
        self.assertFalse(got.of)


if __name__ == "__main__":
    unittest.main()
