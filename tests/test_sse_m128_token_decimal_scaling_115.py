import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_scaled_u64 as cpu  # noqa: E402
import token_decimal_scaling_115 as mod  # noqa: E402


class StubImage:
    def __init__(self, raw):
        self.data = bytes(raw) + bytes(16)

    def fetch(self, va):
        return cpu.decode(self.data, va, va)

    def read_only(self, va):
        return None


def machine(raw, dest=None, src=None, rax=0x1000, mem=None):
    m = mod.Machine(StubImage(raw))
    m.xmm[0] = dest
    m.xmm[1] = src
    m.set_reg(cpu.RAX, rax)
    if mem:
        m.mem.update(mem)
    return m


SRC = bytes(range(16))
DEST = bytes([0xF0] * 16)


class SseM128Tests(unittest.TestCase):
    def test_por_unaligned_memory_source_refused(self):
        # 66 0f eb 00 = por xmm0, [rax] with rax unaligned
        m = machine([0x66, 0x0F, 0xEB, 0x00], DEST, rax=0x1001,
                    mem={0x1001 + i: b for i, b in enumerate(SRC)})
        with self.assertRaises(cpu.ToolError):
            m.step()

    def test_pcmpeqd_unknown_source_is_unknown(self):
        # 66 0f 76 c1 = pcmpeqd xmm0, xmm1 with xmm1 unset
        m = machine([0x66, 0x0F, 0x76, 0xC1], DEST, src=None)
        m.step()
        self.assertIsNone(m.xmm[0])

    def test_movdqa_unaligned_memory_source_refused(self):
        # 66 0f 6f 00 = movdqa xmm0, [rax] with rax unaligned
        m = machine([0x66, 0x0F, 0x6F, 0x00], DEST, rax=0x1001,
                    mem={0x1001 + i: b for i, b in enumerate(SRC)})
        with self.assertRaises(cpu.ToolError):
            m.step()

    def test_aligned_and_register_forms_unchanged(self):
        m = machine([0x66, 0x0F, 0xEB, 0x00], DEST,
                    mem={0x1000 + i: b for i, b in enumerate(SRC)})
        m.step()
        self.assertEqual(m.xmm[0], bytes(a | b for a, b in zip(DEST, SRC)))
        m = machine([0x66, 0x0F, 0x76, 0xC1], SRC, src=SRC)
        m.step()
        self.assertEqual(m.xmm[0], b"\xff" * 16)
        m = machine([0x66, 0x0F, 0x6F, 0xC1], DEST, src=SRC)
        m.step()
        self.assertEqual(m.xmm[0], SRC)


if __name__ == "__main__":
    unittest.main()
