"""FF /2 CALL r/m64 memory forms + legacy-SSE form checks (node #115).

Standalone harness: machines are built with __new__ and stubbed
image/operand/read/call, so no binary bytes are needed. Encodings:
FF 10 = call [rax], FF 50 08 = call [rax+8] (ModRM reg field 2,
mod != 3); 66 0F D7 PMOVMSKB is register-only (#UD on mod != 3);
66 0F 74 PCMPEQB / 66 0F DB PAND m128 sources must be 16-aligned.
"""
import pathlib
import sys
import types
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))

import decimal_scaled_u64 as core  # noqa: E402
import hash_signature_record_115 as hsr  # noqa: E402
import json_pretty_writers_115 as jpw  # noqa: E402


def insn(key, modrm_byte, size=2, wide16=False):
    return types.SimpleNamespace(key=key, modrm=1, size=size, rex=0,
                                 wide16=wide16, rep=0, va=0x1000, off=0)


def machine(cls, instruction, modrm_byte):
    m = cls.__new__(cls)
    m.pc = 0x1000
    m.seen = set()
    m.image = types.SimpleNamespace(
        data=bytes([0xFF, modrm_byte, 0x08]), slots={0x64E13D8: 0x7777},
        fetch=lambda pc: instruction)
    m.calls = []
    m.call = lambda target, where: m.calls.append((target, where))
    return m


class JsonPrettyIndirectCall(unittest.TestCase):
    def test_call_memory_operand(self):
        m = machine(jpw.Emu, insn(0xFF, 0x10), 0x10)  # FF 10 call [rax]
        m.operand = lambda i: ("m", 0, None, 1, 0)
        m.read = lambda operand, bits: 0x5000
        m.step()
        self.assertEqual(m.calls, [(0x5000, 0x1000)])
        self.assertEqual(m.pc, 0x1002)

    def test_call_memory_unknown_target_fails(self):
        m = machine(jpw.Emu, insn(0xFF, 0x10), 0x10)
        m.operand = lambda i: ("m", 0, None, 1, 0)
        m.read = lambda operand, bits: None
        with self.assertRaises(core.ToolError):
            m.step()

    def test_call_rip_relative_slot_preserved(self):
        m = machine(jpw.Emu, insn(0xFF, 0x15, size=6), 0x15)  # call [rip+d]
        m.operand = lambda i: ("m", None, None, 1, 0x64E13D8)
        m.read = lambda operand, bits: self.fail("slot form must not read")
        m.step()
        self.assertEqual(m.calls, [(0x7777, 0x1000)])


class HashSignatureIndirectCall(unittest.TestCase):
    def test_call_memory_operand(self):
        m = machine(hsr.Machine, insn(0xFF, 0x50, size=3), 0x50)  # FF 50 08
        m.operand = lambda i: ("m", 0, None, 1, 8)
        m.read = lambda operand, bits: 0x6000
        m.step()
        self.assertEqual(m.calls, [(0x6000, 0x1000)])
        self.assertEqual(m.pc, 0x1003)

    def test_call_register_still_works(self):
        m = machine(hsr.Machine, insn(0xFF, 0xD0), 0xD0)  # FF D0 call rax
        m.operand = lambda i: ("r", 0)
        m.read = lambda operand, bits: 0x6000
        m.step()
        self.assertEqual(m.calls, [(0x6000, 0x1000)])


class HashSignatureSseForms(unittest.TestCase):
    def test_pmovmskb_memory_form_rejected(self):
        m = machine(hsr.Machine, insn((0x0F, 0xD7), 0x00, wide16=True), 0x00)
        m.operand = lambda i: ("m", 0, None, 1, 0)
        m.xmm = [bytes(16)] * 16
        with self.assertRaises(core.ToolError):
            m.step()

    def test_pcmpeqb_unaligned_m128_rejected(self):
        m = machine(hsr.Machine, insn((0x0F, 0x74), 0x00, wide16=True), 0x00)
        m.operand = lambda i: ("m", 0, None, 1, 0)
        m.address = lambda operand: 0x1001
        m.xmm = [bytes(16)] * 16
        with self.assertRaises(core.ToolError):
            m.step()

    def test_pcmpeqb_aligned_m128_computes(self):
        m = machine(hsr.Machine, insn((0x0F, 0x74), 0x00, wide16=True), 0x00)
        m.operand = lambda i: ("m", 0, None, 1, 0)
        m.address = lambda operand: 0x1000
        src = bytes(range(16))
        m.load = lambda at, size: int.from_bytes(src[at - 0x1000:at - 0x1000 + 8], "little")
        m.xmm = [bytes(range(16))] + [None] * 15
        m.step()
        self.assertEqual(m.xmm[0], b"\xff" * 16)


if __name__ == "__main__":
    unittest.main()
