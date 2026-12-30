import pathlib, struct, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def doubles(low, high):
    return (struct.unpack("<Q", struct.pack("<d", low))[0]
            | struct.unpack("<Q", struct.pack("<d", high))[0] << 64)


class CvtE6Tests(unittest.TestCase):
    def run_op(self, raw, source):
        machine = x86_115.Machine(None)
        machine.xmm[0] = 0xAAAAAAAAAAAAAAAA_BBBBBBBBBBBBBBBB
        machine.xmm[1] = source
        machine.regs[0] = x86_115.HEAP_BASE
        machine.memory.put_bytes(x86_115.HEAP_BASE,
                                 source.to_bytes(16, "little"))
        machine.step(x86_115.decode(window(raw), 0))
        return machine.xmm[0]

    def test_cvttpd2dq_truncates_and_zeroes_upper(self):
        result = self.run_op([0x66, 0x0F, 0xE6, 0xC1], doubles(1.9, -1.9))
        self.assertEqual(result, 1 | 0xFFFFFFFF << 32)

    def test_cvtpd2dq_rounds_to_nearest_even(self):
        # 2.5 -> 2 (even), 3.5 -> 4 (even), under the default MXCSR.
        result = self.run_op([0xF2, 0x0F, 0xE6, 0xC1], doubles(2.5, 3.5))
        self.assertEqual(result, 2 | 4 << 32)

    def test_cvtpd2dq_invalid_gives_indefinite(self):
        result = self.run_op([0xF2, 0x0F, 0xE6, 0xC1],
                             doubles(float("nan"), 2147483648.0))
        self.assertEqual(result, 0x80000000 | 0x80000000 << 32)

    def test_cvtdq2pd_sign_extends_low_dwords(self):
        source = 0xFFFFFFFF | 2 << 32 | 0xDEADBEEF << 64
        result = self.run_op([0xF3, 0x0F, 0xE6, 0xC1], source)
        self.assertEqual(result, doubles(-1.0, 2.0))

    def test_memory_source_and_decode(self):
        result = self.run_op([0x66, 0x0F, 0xE6, 0x00], doubles(-2.9, 7.1))
        self.assertEqual(result, 0xFFFFFFFE | 7 << 32)
        for prefix, name in ((0x66, "cvttpd2dq"), (0xF2, "cvtpd2dq"),
                             (0xF3, "cvtdq2pd")):
            row = x86_115.decode(window([prefix, 0x0F, 0xE6, 0xC1]), 0)
            self.assertEqual(row.op, name)


if __name__ == "__main__":
    unittest.main()
