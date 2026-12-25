import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hip3_subrecord_helpers_115 as target  # noqa: E402


class FakeImage(target.Image):
    def __init__(self, code, base=0x1000):
        self.base = base
        self.code = bytes(code)
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        off = va - self.base
        chunk = self.code[off : off + n]
        if len(chunk) < n:
            chunk += b"\x90" * (n - len(chunk))
        return chunk


class Hip3SubrecordShl64Tests(unittest.TestCase):
    def run_shl64(self, rax, imm, init_flags=(False, False, False)):
        img = FakeImage(b"\x48\xc1\xe0" + bytes([imm]) + b"\xc3")
        m = target.Machine(img, {})
        m.regs[0] = rax
        m.zf, m.cf, m.of = init_flags
        m.run(img.base)
        return m

    def test_count_zero_preserves_flags(self):
        for imm in (0, 64):
            m = self.run_shl64(0x8000_0000_0000_0001, imm, init_flags=(True, True, False))
            self.assertEqual((m.zf, m.cf, m.of), (True, True, False))

    def test_1bit_shl64_sets_of(self):
        m = self.run_shl64(0x4000_0000_0000_0000, 1)
        self.assertEqual((m.zf, m.cf, m.of), (False, False, True))
        m = self.run_shl64(0xC000_0000_0000_0000, 1)
        self.assertEqual((m.zf, m.cf, m.of), (False, True, False))
        m = self.run_shl64(0x8000_0000_0000_0000, 1)
        self.assertEqual((m.zf, m.cf, m.of), (True, True, True))
        m = self.run_shl64(0x4000_0000_0000_0000, 2)
        self.assertIsNone(m.of)


if __name__ == "__main__":
    unittest.main()
