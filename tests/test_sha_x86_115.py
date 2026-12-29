import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


# Vectors generated on the host CPU with the SHA intrinsics for these
# fixed inputs, not from this interpreter.
A = 0x112233445566778899AABBCCDDEEFF00
B = 0x0102030405060708090A0B0C0D0E0F10


class ShaTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        m.xmm[0] = A
        m.xmm[1] = B
        return m

    def test_sha1_rounds_and_nexte(self):
        for imm, expected in enumerate((
                0x81FBC57BB805A7B2016D0B93C65D6829,
                0x88466BF8CC0EDEC4E60C5521E951229A,
                0x7D3651C7FA3990EFB3681EFEA494C9FA,
                0x7FBDFE1C1992234D19353C5200335828)):
            m = self.machine()
            m.step(dec([0x0F, 0x3A, 0xCC, 0xC1, imm]))  # sha1rnds4 xmm0, xmm1, imm
            self.assertEqual(m.xmm[0], expected)
        m = self.machine()
        m.step(dec([0x0F, 0x38, 0xC8, 0xC1]))  # sha1nexte xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x054A8FD505060708090A0B0C0D0E0F10)

    def test_message_schedule(self):
        for opcode, expected in (
                (0xC9, 0x888888888888888898A8B8C8D8E8F808),   # sha1msg1
                (0xCA, 0x28486898B8D8F908294969B9EB4D2F31),   # sha1msg2
                (0xCC, 0xB3A212035C3D7DCE218ED31302E42364),   # sha256msg1
                (0xCD, 0x23DFE92D1E93C7DBDB8D7BEDA15342A2)):  # sha256msg2
            m = self.machine()
            m.step(dec([0x0F, 0x38, opcode, 0xC1]))
            self.assertEqual(m.xmm[0], expected)

    def test_sha256rnds2_implicit_xmm0_and_memory(self):
        m = self.machine()
        m.xmm[2] = A
        m.xmm[0] = 0x0A0B0C0D010203045566778899AABBCC
        m.step(dec([0x0F, 0x38, 0xCB, 0xD1]))  # sha256rnds2 xmm2, xmm1
        self.assertEqual(m.xmm[2], 0xFD3AA4A6F753A1CE0C366BAB3B4B7D7D)
        m = self.machine()
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, B.to_bytes(16, "little"))
        m.step(dec([0x0F, 0x38, 0xC9, 0x00]))  # sha1msg1 xmm0, [rax]
        self.assertEqual(m.xmm[0], 0x888888888888888898A8B8C8D8E8F808)

    def test_wrong_prefix_refused(self):
        for raw in ([0x66, 0x0F, 0x38, 0xC9, 0xC1],
                    [0xF2, 0x0F, 0x38, 0xCB, 0xC1],
                    [0xF3, 0x0F, 0x3A, 0xCC, 0xC1, 0x00]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
