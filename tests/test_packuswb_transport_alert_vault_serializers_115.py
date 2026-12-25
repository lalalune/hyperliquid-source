"""PACKUSWB 66 0F 67 in the transport-alert and vault-serializer #115 tools.

Both tools run node #115 bodies (the AlertConfig pretty-JSON writer
0x4783f20 and its helpers on the funding_rate115 evaluator; the Vault
tagged writer 0x44a66f0 and MessagePack writer 0x44a6a20 on the
bole_rate115 evaluator); neither shared decoder had a PACKUSWB branch,
so the instruction failed closed.  These tests drive each tool's
decode wrapper and Machine.step directly.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_alert_json_115 as alert_tool  # noqa: E402
import vault_serializers_115 as vault_tool  # noqa: E402

VA = 0x100000
TOOLS = (
    (alert_tool, alert_tool.AlertMachine, alert_tool.core),
    (vault_tool, vault_tool.JumpMachine, vault_tool.base),
)


def words(*values):
    return sum((v & 0xFFFF) << (16 * i) for i, v in enumerate(values))


def reader(code):
    blob = bytes(code) + bytes(16)
    return lambda va, n: blob[va - VA:va - VA + n]


class FakeMemory:
    def __init__(self, blob=b"", base=0):
        self.blob, self.base = blob, base

    def bytes_at(self, addr, count):
        return self.blob[addr - self.base:addr - self.base + count]


def machine(cls, xmm=None, regs=None, memory=None):
    m = object.__new__(cls)
    m.xmm = list(xmm or [0] * 16)
    m.regs = list(regs or [0] * 16)
    m.memory = memory or FakeMemory()
    m.cf = m.zf = m.sf = m.of = m.pf = True
    return m


class PackuswbTest(unittest.TestCase):
    def test_register_form_both_tools(self):
        for tool, _cls, _core in TOOLS:
            row = tool.decode_with_packuswb(reader(b"\x66\x0f\x67\xca"), VA)
            self.assertEqual((row.op, row.a, row.b, row.size),
                             ("packuswb", ("x", 1), ("x", 2), 4))
            row = tool.decode_with_packuswb(reader(b"\x66\x45\x0f\x67\xca"), VA)
            self.assertEqual((row.a, row.b, row.size), (("x", 9), ("x", 10), 5))

    def test_step_saturates_signed_words_flags_unchanged(self):
        left = words(0, 1, 255, 256, 32767, -1, -128, 100)
        right = words(-32768, 200, 300, -5, 42, 255, 256, 7)
        expected = bytes([0, 1, 255, 255, 255, 0, 0, 100,
                          0, 200, 255, 0, 42, 255, 255, 7])
        for _tool, cls, core in TOOLS:
            m = machine(cls, xmm=[left, right] + [0] * 14)
            row = core.Insn(VA, 4, "packuswb", ("x", 0), ("x", 1), 16)
            self.assertEqual(m.step(row), VA + 4)
            self.assertEqual(m.xmm[0].to_bytes(16, "little"), expected)
            self.assertTrue(m.cf and m.zf and m.sf and m.of and m.pf)

    def test_memory_source_aligned_and_unaligned(self):
        src = words(*([300] * 8)).to_bytes(16, "little") + bytes(16)
        for tool, cls, _core in TOOLS:
            row = tool.decode_with_packuswb(reader(b"\x66\x0f\x67\x00"), VA)
            self.assertEqual(row.b[0], "m")
            m = machine(cls, regs=[0x2000] + [0] * 15,
                        memory=FakeMemory(src, 0x2000))
            self.assertEqual(m.step(row), VA + 4)
            self.assertEqual(m.xmm[0].to_bytes(16, "little"),
                             bytes(8) + bytes([255] * 8))
            m.regs[0] = 0x2001
            with self.assertRaises(tool.Halt):
                m.step(row)

    def test_rip_relative_and_sib_decode(self):
        for tool, _cls, _core in TOOLS:
            row = tool.decode_with_packuswb(
                reader(b"\x66\x0f\x67\x05\x10\x00\x00\x00"), VA)
            self.assertEqual(row.b, ("m", None, None, 1, VA + 8 + 0x10, False))
            row = tool.decode_with_packuswb(reader(b"\x66\x0f\x67\x04\x48"), VA)
            self.assertEqual(row.b, ("m", 0, 1, 2, 0, False))

    def test_unprefixed_and_f3_forms_fail_closed(self):
        for tool, _cls, core in TOOLS:
            with self.assertRaises(core.EvidenceError):
                tool.decode_with_packuswb(reader(b"\x0f\x67\xca"), VA)
            with self.assertRaises(core.EvidenceError):
                tool.decode_with_packuswb(reader(b"\xf3\x0f\x67\xca"), VA)


if __name__ == "__main__":
    unittest.main()
