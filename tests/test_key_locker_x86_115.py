import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class KeyLockerTests(unittest.TestCase):
    def test_decode_forms(self):
        # F3 0F38 DC mod=11 LOADIWKEY xmm1, xmm2; the same opcode with a
        # memory operand is AESENC128KL xmm1, m384 (handle).
        cases = [
            ([0xF3, 0x0F, 0x38, 0xDC, 0xCA], "loadiwkey"),
            ([0xF3, 0x0F, 0x38, 0xDC, 0x08], "aesenc128kl"),
            ([0xF3, 0x0F, 0x38, 0xDD, 0x08], "aesdec128kl"),
            ([0xF3, 0x0F, 0x38, 0xDE, 0x08], "aesenc256kl"),
            ([0xF3, 0x0F, 0x38, 0xDF, 0x08], "aesdec256kl"),
            ([0xF3, 0x0F, 0x38, 0xD8, 0x00], "aesencwide128kl"),
            ([0xF3, 0x0F, 0x38, 0xD8, 0x08], "aesdecwide128kl"),
            ([0xF3, 0x0F, 0x38, 0xD8, 0x10], "aesencwide256kl"),
            ([0xF3, 0x0F, 0x38, 0xD8, 0x18], "aesdecwide256kl"),
            ([0xF3, 0x0F, 0x38, 0xFA, 0xC3], "encodekey128"),
            ([0xF3, 0x0F, 0x38, 0xFB, 0xC3], "encodekey256"),
        ]
        for raw, name in cases:
            with self.subTest(name=name):
                row = x86_115.decode(window(raw), 0)
                self.assertEqual((row.op, row.size), (name, len(raw)))

    def test_step_refuses_unmodeled_key_locker_state(self):
        m = x86_115.Machine(None)
        for raw in ([0xF3, 0x0F, 0x38, 0xDC, 0xCA],
                    [0xF3, 0x0F, 0x38, 0xDC, 0x08],
                    [0xF3, 0x0F, 0x38, 0xFA, 0xC3]):
            with self.subTest(raw=raw):
                with self.assertRaises(x86_115.Halt):
                    m.step(x86_115.decode(window(raw), 0))

    def test_invalid_forms_rejected(self):
        # AESDEC128KL has no register form; ENCODEKEY128 is register-only;
        # the wide forms are memory-only with a /0-/3 opcode extension.
        for raw in ([0xF3, 0x0F, 0x38, 0xDD, 0xCA],
                    [0xF3, 0x0F, 0x38, 0xFA, 0x03],
                    [0xF3, 0x0F, 0x38, 0xD8, 0xC0],
                    [0xF3, 0x0F, 0x38, 0xD8, 0x20],
                    [0x66, 0x0F, 0x38, 0xDC, 0xCA]):  # 66 is AESENC, not KL
            with self.subTest(raw=raw):
                with self.assertRaises(x86_115.EvidenceError):
                    x86_115.decode(window(raw), 0)

    def test_sibling_crc32_unchanged(self):
        row = x86_115.decode(window([0xF2, 0x0F, 0x38, 0xF0, 0xD8]), 0)
        self.assertEqual(row.op, "crc32")


if __name__ == "__main__":
    unittest.main()
