import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def decode(raw):
    return x86_115.decode(window(raw), 0)


class MovxPrefixFormTests(unittest.TestCase):
    def test_mmx_and_invalid_prefix_forms_are_refused(self):
        for raw in ([0x0F, 0x6F, 0xC8],        # MOVQ mm1, mm0
                    [0x0F, 0x7F, 0xC8],        # MOVQ mm0, mm1
                    [0x0F, 0x6F, 0x00],        # MOVQ mm0, [rax]
                    [0xF2, 0x0F, 0x6F, 0xC8],  # no such SSE form
                    [0xF2, 0x0F, 0x7F, 0xC8],
                    [0xF3, 0x0F, 0x28, 0xC8],  # MOVAPS takes no F3
                    [0xF2, 0x0F, 0x28, 0xC8],
                    [0xF3, 0x0F, 0x29, 0xC8],
                    [0xF2, 0x0F, 0x29, 0x00]):
            with self.subTest(raw=raw):
                with self.assertRaises(x86_115.EvidenceError):
                    decode(raw)

    def test_sse_vector_move_forms_still_decode_and_step(self):
        for raw in ([0x0F, 0x10, 0xC8], [0x66, 0x0F, 0x10, 0xC8],
                    [0x0F, 0x11, 0xC8], [0x66, 0x0F, 0x11, 0xC8],
                    [0x0F, 0x28, 0xC8], [0x66, 0x0F, 0x28, 0xC8],
                    [0x0F, 0x29, 0xC8], [0x66, 0x0F, 0x29, 0xC8],
                    [0x66, 0x0F, 0x6F, 0xC8], [0xF3, 0x0F, 0x6F, 0xC8],
                    [0x66, 0x0F, 0x7F, 0xC8], [0xF3, 0x0F, 0x7F, 0xC8]):
            with self.subTest(raw=raw):
                self.assertEqual(decode(raw).op, "movx")
        machine = x86_115.Machine(None)
        machine.xmm[0] = 0x00112233445566778899AABBCCDDEEFF
        machine.step(decode([0xF3, 0x0F, 0x6F, 0xC8]))   # movdqu xmm1, xmm0
        self.assertEqual(machine.xmm[1], machine.xmm[0])


if __name__ == "__main__":
    unittest.main()
