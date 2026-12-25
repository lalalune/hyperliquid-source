"""PSADBW 66 0F F6 in the two chrono #115 interpreters.

Both tools run node #115 bodies (chrono parse_rfc2822 0x161fa20 and the
format::scan helpers such as number 0x161f900) on the shared bole_rate115
evaluator with their own Machine.step overrides; that decoder had no
PSADBW branch, so the instruction failed closed.  These tests drive each
tool's decode wrapper and Machine.step directly.
"""
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_rate115 as cpu  # noqa: E402
import chrono_rfc2822_parse_115 as rfc_tool  # noqa: E402
import chrono_scan_family_115 as scan_tool  # noqa: E402

VA = 0x100000


def packed(*values):
    return sum((v & 0xFF) << (8 * i) for i, v in enumerate(values))


def reader(code):
    blob = bytes(code) + bytes(16)
    return lambda va, n: blob[va - VA:va - VA + n]


class FakeMemory:
    def __init__(self, blob=b"", base=0):
        self.blob, self.base = blob, base

    def bytes_at(self, addr, count):
        return self.blob[addr - self.base:addr - self.base + count]


def machine(tool, xmm=None, regs=None, memory=None):
    m = object.__new__(tool.Machine)
    m.xmm = list(xmm or [0] * 16)
    m.regs = list(regs or [0] * 16)
    m.memory = memory or FakeMemory()
    m.cf = m.zf = m.sf = m.of = m.pf = True
    return m


class PsadbwTest(unittest.TestCase):
    def decoders(self):
        return (rfc_tool.decode_with_psadbw, scan_tool.decode_with_psadbw)

    def test_register_form_both_tools(self):
        for decode in self.decoders():
            row = decode(reader(b"\x66\x0f\xf6\xca"), VA)  # psadbw xmm1, xmm2
            self.assertEqual((row.op, row.a, row.b, row.size), ("psadbw", ("x", 1), ("x", 2), 4))
            row = decode(reader(b"\x66\x45\x0f\xf6\xca"), VA)  # psadbw xmm9, xmm10
            self.assertEqual((row.a, row.b, row.size), (("x", 9), ("x", 10), 5))

    def test_step_sums_each_half_flags_unchanged(self):
        left = packed(0, 10, 255, 3, 100, 100, 7, 7, 255, 0, 1, 2, 3, 4, 5, 6)
        right = packed(5, 0, 0, 3, 90, 110, 7, 9, 0, 255, 1, 2, 3, 4, 5, 6)
        for tool in (rfc_tool, scan_tool):
            m = machine(tool, xmm=[left, right] + [0] * 14)
            row = cpu.Insn(VA, 4, "psadbw", ("x", 0), ("x", 1), 16)
            self.assertEqual(m.step(row), VA + 4)
            low = 5 + 10 + 255 + 0 + 10 + 10 + 0 + 2
            high = 255 + 255
            self.assertEqual(m.xmm[0], low | (high << 64))
            self.assertTrue(m.cf and m.zf and m.sf and m.of and m.pf)

    def test_memory_source_aligned_and_unaligned(self):
        src = packed(*([1] * 16))
        blob = src.to_bytes(16, "little") + bytes(16)
        for tool, decode in zip((rfc_tool, scan_tool), self.decoders()):
            row = decode(reader(b"\x66\x0f\xf6\x00"), VA)  # psadbw xmm0, [rax]
            self.assertEqual(row.b[0], "m")
            m = machine(tool, xmm=[0] * 16, regs=[0x2000] + [0] * 15,
                        memory=FakeMemory(blob, 0x2000))
            self.assertEqual(m.step(row), VA + 4)
            self.assertEqual(m.xmm[0], 8 | (8 << 64))
            m.regs[0] = 0x2001
            with self.assertRaises(tool.Halt):
                m.step(row)

    def test_rip_relative_and_sib_decode(self):
        for decode in self.decoders():
            row = decode(reader(b"\x66\x0f\xf6\x05\x10\x00\x00\x00"), VA)
            self.assertEqual(row.b, ("m", None, None, 1, VA + 8 + 0x10, False))
            row = decode(reader(b"\x66\x0f\xf6\x04\x48"), VA)  # psadbw xmm0, [rax+rcx*2]
            self.assertEqual(row.b, ("m", 0, 1, 2, 0, False))

    def test_unprefixed_and_f3_forms_fail_closed(self):
        for decode in self.decoders():
            with self.assertRaises(cpu.EvidenceError):
                decode(reader(b"\x0f\xf6\xca"), VA)  # MMX form not modelled
            with self.assertRaises(cpu.EvidenceError):
                decode(reader(b"\xf3\x0f\xf6\xca"), VA)


if __name__ == "__main__":
    unittest.main()
