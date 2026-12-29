import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


# Vectors generated on the host CPU with the AES intrinsics for these
# fixed state/key inputs, not from this interpreter.
STATE = 0x02F1E0CFBEAD9C8B7A69584736251403
KEY = 0x878E959CA3AAB1B8BFC6CDD4DBE2E9F0


class AesTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        m.xmm[0] = STATE
        m.xmm[1] = KEY
        return m

    def test_encrypt_rounds(self):
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x38, 0xDC, 0xC1]))  # aesenc xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x46FE4ED1957DCE1F31EE3752475B955A)
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x38, 0xDD, 0xC1]))  # aesenclast xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x29776F1679955085BA671374AC77838B)

    def test_decrypt_rounds_and_imc(self):
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x38, 0xDE, 0xC1]))  # aesdec xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x42DC7568A9F0FF9E09A6596AC8B85CDC)
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x38, 0xDF, 0xC1]))  # aesdeclast xmm0, xmm1
        self.assertEqual(m.xmm[0], 0xA36A89C3C968EF76E5ED56C266FA4925)
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x38, 0xDB, 0xC1]))  # aesimc xmm0, xmm1
        self.assertEqual(m.xmm[0], 0xF9D4EBC6DDF0CFE2F73145E37EE30CB1)

    def test_keygenassist_and_memory_source(self):
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x3A, 0xDF, 0xC1, 0x01]))  # aeskeygenassist xmm0, xmm1, 1
        self.assertEqual(m.xmm[0], 0xDE17192B17192ADE4808B4BC08B4BD48)
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x3A, 0xDF, 0xC1, 0x8B]))
        self.assertEqual(m.xmm[0], 0xDE1719A117192ADE4808B43608B4BD48)
        m = self.machine()
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, KEY.to_bytes(16, "little"))
        m.step(dec([0x66, 0x0F, 0x38, 0xDC, 0x00]))  # aesenc xmm0, [rax]
        self.assertEqual(m.xmm[0], 0x46FE4ED1957DCE1F31EE3752475B955A)

    def test_wrong_prefix_refused(self):
        for raw in ([0x0F, 0x38, 0xDC, 0xC1],
                    [0xF2, 0x0F, 0x38, 0xDC, 0xC1],
                    [0xF3, 0x0F, 0x3A, 0xDF, 0xC1, 0x01]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
