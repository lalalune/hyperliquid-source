"""PMAXSW 66 0F EE in the two chrono #115 interpreters.

Both tools run node #115 bodies (chrono parse_internal 0x1620be0 and
scan::timezone_offset 0x1625210) on the shared bole_rate115 evaluator
with their own Machine.step overrides; that decoder had no PMAXSW
branch, so the instruction failed closed.  These tests drive each
tool's decode wrapper and Machine.step directly.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_rate115 as cpu  # noqa: E402
import chrono_parse_internal_115 as internal_tool  # noqa: E402
import chrono_tz_offset_115 as tz_tool  # noqa: E402

VA = 0x100000


def packed(*values):
    return sum((v & 0xFFFF) << (16 * i) for i, v in enumerate(values))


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


class PmaxswTest(unittest.TestCase):
    def decoders(self):
        return (internal_tool.decode_with_pmaxsw, tz_tool.decode_with_pmaxsw)

    def test_register_form_both_tools(self):
        for decode in self.decoders():
            row = decode(reader(b"\x66\x0f\xee\xca"), VA)  # pmaxsw xmm1, xmm2
            self.assertEqual((row.op, row.a, row.b, row.size), ("pmaxsw", ("x", 1), ("x", 2), 4))
            row = decode(reader(b"\x66\x45\x0f\xee\xca"), VA)  # pmaxsw xmm9, xmm10
            self.assertEqual((row.a, row.b, row.size), (("x", 9), ("x", 10), 5))

    def test_step_signed_lane_max_flags_unchanged(self):
        left = packed(0, -1, 32767, -32768, 100, -100, 5, 5)
        right = packed(-5, 1, -32768, 32767, 99, -99, 5, 6)
        for tool in (internal_tool, tz_tool):
            m = machine(tool, xmm=[left, right] + [0] * 14)
            row = cpu.Insn(VA, 4, "pmaxsw", ("x", 0), ("x", 1), 16)
            self.assertEqual(m.step(row), VA + 4)
            self.assertEqual(m.xmm[0], packed(0, 1, 32767, 32767, 100, -99, 5, 6))
            self.assertTrue(m.cf and m.zf and m.sf and m.of and m.pf)

    def test_memory_source_aligned_and_unaligned(self):
        src = packed(*([7] * 8))
        blob = src.to_bytes(16, "little") + bytes(16)
        for tool, decode in zip((internal_tool, tz_tool), self.decoders()):
            row = decode(reader(b"\x66\x0f\xee\x00"), VA)  # pmaxsw xmm0, [rax]
            self.assertEqual(row.b[0], "m")
            m = machine(tool, xmm=[packed(*([3] * 8))] + [0] * 15,
                        regs=[0x2000] + [0] * 15,
                        memory=FakeMemory(blob, 0x2000))
            self.assertEqual(m.step(row), VA + 4)
            self.assertEqual(m.xmm[0], packed(*([7] * 8)))
            m.regs[0] = 0x2001
            with self.assertRaises(tool.Halt):
                m.step(row)

    def test_rip_relative_and_sib_decode(self):
        for decode in self.decoders():
            row = decode(reader(b"\x66\x0f\xee\x05\x10\x00\x00\x00"), VA)
            self.assertEqual(row.b, ("m", None, None, 1, VA + 8 + 0x10, False))
            row = decode(reader(b"\x66\x0f\xee\x04\x48"), VA)  # pmaxsw xmm0, [rax+rcx*2]
            self.assertEqual(row.b, ("m", 0, 1, 2, 0, False))

    def test_unprefixed_and_f3_forms_fail_closed(self):
        for decode in self.decoders():
            with self.assertRaises(cpu.EvidenceError):
                decode(reader(b"\x0f\xee\xca"), VA)  # MMX form not modelled
            with self.assertRaises(cpu.EvidenceError):
                decode(reader(b"\xf3\x0f\xee\xca"), VA)


if __name__ == "__main__":
    unittest.main()
