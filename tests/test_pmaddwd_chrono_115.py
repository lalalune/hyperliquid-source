"""PMADDWD 66 0F F5 in the two chrono #115 interpreters.

Both tools run node #115 bodies (chrono parse_internal 0x1620be0 and
scan::timezone_offset 0x1625210) on the shared bole_rate115 evaluator with
their own Machine.step overrides; that decoder had no PMADDWD branch, so
the instruction failed closed.  These tests drive each tool's decode
wrapper and Machine.step directly.
"""
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_rate115 as cpu  # noqa: E402
import chrono_parse_internal_115 as parse_tool  # noqa: E402
import chrono_tz_offset_115 as tz_tool  # noqa: E402

VA = 0x100000


def words(*values):
    return sum((v & 0xFFFF) << (16 * i) for i, v in enumerate(values))


def dwords(value):
    return [struct.unpack_from("<i", value.to_bytes(16, "little"), 4 * i)[0] for i in range(4)]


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


class PmaddwdTest(unittest.TestCase):
    def decoders(self):
        return (parse_tool.decode_with_bit_test, tz_tool.decode_with_pmaddwd)

    def test_register_form_both_tools(self):
        for decode in self.decoders():
            row = decode(reader(b"\x66\x0f\xf5\xca"), VA)  # pmaddwd xmm1, xmm2
            self.assertEqual((row.op, row.a, row.b, row.size), ("pmaddwd", ("x", 1), ("x", 2), 4))
            row = decode(reader(b"\x66\x45\x0f\xf5\xca"), VA)  # pmaddwd xmm9, xmm10
            self.assertEqual((row.a, row.b, row.size), (("x", 9), ("x", 10), 5))

    def test_step_signed_pairwise_flags_unchanged(self):
        left = words(1, 2, -3, 4, 32767, 1, -32768, -32768)
        right = words(10, 20, 5, -6, 2, -1, -32768, -32768)
        for tool in (parse_tool, tz_tool):
            m = machine(tool, xmm=[left, right] + [0] * 14)
            row = cpu.Insn(VA, 4, "pmaddwd", ("x", 0), ("x", 1), 16)
            self.assertEqual(m.step(row), VA + 4)
            # last lane: (-32768)*(-32768)*2 wraps to -2**31
            self.assertEqual(dwords(m.xmm[0]), [50, -39, 65533, -2**31])
            self.assertTrue(m.cf and m.zf and m.sf and m.of and m.pf)

    def test_memory_source_aligned_and_unaligned(self):
        src = words(3, 4, 0, 0, 0, 0, 0, 0)
        blob = src.to_bytes(16, "little") + bytes(16)
        for tool, decode in zip((parse_tool, tz_tool), self.decoders()):
            row = decode(reader(b"\x66\x0f\xf5\x00"), VA)  # pmaddwd xmm0, [rax]
            self.assertEqual(row.b[0], "m")
            regs = [0] * 16
            regs[cpu.RAX] = 0x2000
            m = machine(tool, xmm=[words(5, 6, 0, 0, 0, 0, 0, 0)] + [0] * 15,
                        regs=regs, memory=FakeMemory(blob, 0x2000))
            m.step(row)
            self.assertEqual(dwords(m.xmm[0])[0], 39)
            regs[cpu.RAX] = 0x2004
            m = machine(tool, xmm=[words(5, 6, 0, 0, 0, 0, 0, 0)] + [0] * 15,
                        regs=regs, memory=FakeMemory(blob, 0x2000))
            with self.assertRaises(cpu.Halt):
                m.step(row)

    def test_rip_relative_and_sib_decode(self):
        for decode in self.decoders():
            row = decode(reader(b"\x66\x0f\xf5\x05" + struct.pack("<i", 0x100)), VA)
            self.assertEqual(row.size, 8)
            self.assertEqual(row.b, ("m", None, None, 1, VA + 8 + 0x100, False))
            row = decode(reader(b"\x66\x0f\xf5\x04\x88"), VA)  # pmaddwd xmm0, [rax+rcx*4]
            self.assertEqual(row.b, ("m", cpu.RAX, cpu.RCX, 4, 0, False))

    def test_unprefixed_and_f3_forms_fail_closed(self):
        for decode in self.decoders():
            with self.assertRaises(cpu.EvidenceError):
                decode(reader(b"\x0f\xf5\xca"), VA)  # MMX form, not modelled
            with self.assertRaises(cpu.EvidenceError):
                decode(reader(b"\xf3\x0f\xf5\xca"), VA)


if __name__ == "__main__":
    unittest.main()
