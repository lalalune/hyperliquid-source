import math
import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import abci_state_save_timed_115 as timed  # noqa: E402
import const_name_flow_115 as flow  # noqa: E402


def decode(code):
    code = code + b"\x90" * 16
    return flow.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)


class ConstNameFlowTests(unittest.TestCase):
    def make_machine(self):
        m = flow.Machine.__new__(flow.Machine)
        m.memory = flow.Memory.__new__(flow.Memory)
        m.memory.image = None
        m.memory.stack = bytearray(flow.STACK_SIZE)
        m.memory.heap = bytearray(flow.HEAP_SIZE)
        m.memory.stack_base = flow.STACK_TOP - flow.STACK_SIZE
        m.memory.fresh = (b"", b"")
        m.memory.statics = {}
        m.memory.overlay = {}
        m.memory.log = None
        m.regs = [0] * 16
        m.xmm = [0] * 16
        m.cf = m.zf = m.sf = m.of = m.pf = False
        return m

    def test_bt_memory_bit_offset_is_not_masked(self):
        # 48 0f a3 08 = bt [rax], rcx.  For a memory operand the signed
        # bit offset addresses the whole bit string: 65 selects bit 1 of
        # the qword at [rax+8], not bit 1 of [rax].
        m = self.make_machine()
        base = flow.HEAP_BASE + 0x100
        m.regs[0] = base
        m.memory.write(base, 8, 0)
        m.memory.write(base + 8, 8, 1 << 1)
        m.regs[1] = 65
        m.step(decode(b"\x48\x0f\xa3\x08"))
        self.assertTrue(m.cf)

        # Offset -1 selects bit 63 of the qword at [rax-8].
        m.memory.write(base - 8, 8, 1 << 63)
        m.memory.write(base, 8, 0)
        m.regs[1] = (1 << 64) - 1
        m.step(decode(b"\x48\x0f\xa3\x08"))
        self.assertTrue(m.cf)

        # 0f a3 08 = bt [rax], ecx: offset 33 is bit 1 of the dword at +4.
        m.memory.write(base, 8, 0)
        m.memory.write(base + 4, 4, 1 << 1)
        m.regs[1] = 33
        m.step(decode(b"\x0f\xa3\x08"))
        self.assertTrue(m.cf)

        # Register form still masks: 48 0f a3 c8 = bt rax, rcx, count 65 -> bit 1.
        m.regs[0] = 1 << 1
        m.regs[1] = 65
        m.step(decode(b"\x48\x0f\xa3\xc8"))
        self.assertTrue(m.cf)
        m.regs[0] = 1 << 2
        m.step(decode(b"\x48\x0f\xa3\xc8"))
        self.assertFalse(m.cf)

    def test_movaps_requires_16_byte_alignment(self):
        m = self.make_machine()
        aligned = flow.HEAP_BASE + 0x40
        unaligned = aligned + 8
        m.memory.put_bytes(aligned, bytes(range(16)))
        m.regs[7] = aligned  # rdi
        m.step(decode(b"\x0f\x28\x07"))  # movaps xmm0, [rdi]
        self.assertEqual(m.xmm[0], int.from_bytes(bytes(range(16)), "little"))

        m.regs[7] = unaligned
        with self.assertRaises(flow.Halt):
            m.step(decode(b"\x0f\x28\x07"))  # unaligned movaps load
        with self.assertRaises(flow.Halt):
            m.step(decode(b"\x0f\x29\x07"))  # unaligned movaps store
        with self.assertRaises(flow.Halt):
            m.step(decode(b"\x66\x0f\x28\x07"))  # unaligned movapd load

        # movups (0f 10) has no alignment requirement.
        m.memory.put_bytes(unaligned, bytes(range(16, 32)))
        m.step(decode(b"\x0f\x10\x07"))
        self.assertEqual(m.xmm[0], int.from_bytes(bytes(range(16, 32)), "little"))

    def test_movdqa_requires_alignment_movdqu_does_not(self):
        m = self.make_machine()
        aligned = flow.HEAP_BASE + 0x40
        unaligned = aligned + 8
        m.memory.put_bytes(unaligned, bytes(range(16, 32)))
        m.regs[7] = unaligned  # rdi
        with self.assertRaises(flow.Halt):
            m.step(decode(b"\x66\x0f\x6f\x07"))  # unaligned movdqa load
        with self.assertRaises(flow.Halt):
            m.step(decode(b"\x66\x0f\x7f\x07"))  # unaligned movdqa store
        # movdqu (f3 0f 6f) has no alignment requirement.
        m.step(decode(b"\xf3\x0f\x6f\x07"))
        self.assertEqual(m.xmm[0], int.from_bytes(bytes(range(16, 32)), "little"))
        # Bare 0f 6f is movq on an MM register and f2 0f 6f / f3 0f 28
        # are not valid encodings: none may run as a 16-byte XMM move.
        for code in (b"\x0f\x6f\x07", b"\xf2\x0f\x6f\x07",
                     b"\xf3\x0f\x28\x07", b"\xf2\x0f\x29\x07"):
            with self.assertRaises(flow.EvidenceError):
                decode(code)

    def test_bt_immediate_form_masks_its_offset(self):
        # 0f ba /4 ib (bt r/m, imm8) is a different instruction whose
        # offset the processor masks to 0-31/0-63, also for a memory
        # operand: it must never reach the memory bit-string path of
        # the register-offset form 0f a3.
        for code, bit in ((b"\x0f\xba\xe0\xff", 31),  # bt eax, 255
                          (b"\x48\x0f\xba\xe0\xff", 63)):  # bt rax, 255
            for value in (1 << bit, ~(1 << bit) & (1 << 64) - 1):
                m = self.make_machine()
                m.regs[0] = value
                m.step(decode(code))
                self.assertEqual(m.cf, value == 1 << bit)
        for bit in (0, 1):
            m = self.make_machine()
            base = m.regs[0] = flow.HEAP_BASE + 0x40
            m.memory.put_bytes(base, bytes(7) + bytes([bit << 7]) + b"\xff" * 24)
            m.memory.put_bytes(base + 31, bytes([(1 - bit) << 7]))  # bit 255 of the string
            m.step(decode(b"\x48\x0f\xba\x20\xff"))  # bt qword [rax], 255
            self.assertEqual(m.cf, bool(bit))


class AbciTimedSsePrefixTests(unittest.TestCase):
    def run_sse(self, two, rep=0, wide16=False, dst=(1.0, 2.0), src=(3.0, 4.0)):
        m = timed.Machine.__new__(timed.Machine)
        m.xmm = [struct.pack("<dd", *dst), struct.pack("<dd", *src)] + [bytes(16)] * 14
        m.pc = 0x1000
        m.operand = lambda insn: ("r", 1)
        insn = types.SimpleNamespace(modrm=0, rex=0, rep=rep, wide16=wide16,
                                     va=0x1000, size=4)
        handled = m.sse(insn, two, bytes([0xC1]))  # modrm: reg xmm0, rm xmm1
        return handled, struct.unpack("<dd", m.xmm[0]), m

    def test_prefix_selects_packed_or_scalar(self):
        # 66 0f 14 unpcklpd: low qwords (1, 3), not dword interleave.
        self.assertEqual(self.run_sse(0x14, wide16=True)[1], (1.0, 3.0))
        # 66 0f 15 unpckhpd control: high qwords (2, 4).
        self.assertEqual(self.run_sse(0x15, wide16=True)[1], (2.0, 4.0))
        # f2 0f 5c subsd: low lane only, high preserved.
        self.assertEqual(self.run_sse(0x5C, rep=0xF2, dst=(5.0, 7.0), src=(2.0, 100.0))[1],
                         (3.0, 7.0))
        # 66 0f 58 addpd / 66 0f 5e divpd: both lanes.
        self.assertEqual(self.run_sse(0x58, wide16=True)[1], (4.0, 6.0))
        self.assertEqual(self.run_sse(0x5E, wide16=True, dst=(6.0, 8.0), src=(2.0, 4.0))[1],
                         (3.0, 2.0))
        # Controls: f2 addsd low only, 66 subpd both lanes.
        self.assertEqual(self.run_sse(0x58, rep=0xF2)[1], (4.0, 2.0))
        self.assertEqual(self.run_sse(0x5C, wide16=True)[1], (-2.0, -2.0))

    def test_divpd_zero_divisor_is_ieee_not_exception(self):
        # divpd by a zero lane: signed infinity, not ZeroDivisionError.
        self.assertEqual(self.run_sse(0x5E, wide16=True, dst=(6.0, 8.0), src=(2.0, 0.0))[1],
                         (3.0, math.inf))
        self.assertEqual(self.run_sse(0x5E, wide16=True, dst=(-6.0, 8.0), src=(0.0, -0.0))[1],
                         (-math.inf, -math.inf))
        # 0.0/0.0 is NaN in that lane; the other lane still computes.
        lo, hi = self.run_sse(0x5E, wide16=True, dst=(0.0, 8.0), src=(0.0, 4.0))[1]
        self.assertTrue(math.isnan(lo))
        self.assertEqual(hi, 2.0)
        # Scalar divsd shares the semantics, high lane preserved.
        self.assertEqual(self.run_sse(0x5E, rep=0xF2, dst=(6.0, 7.0), src=(0.0, 1.0))[1],
                         (math.inf, 7.0))

    def test_unpckhps_dword_interleave(self):
        m = timed.Machine.__new__(timed.Machine)
        m.xmm = [struct.pack("<4I", 10, 11, 12, 13),
                 struct.pack("<4I", 20, 21, 22, 23)] + [bytes(16)] * 14
        m.pc = 0x1000
        m.operand = lambda insn: ("r", 1)
        insn = types.SimpleNamespace(modrm=0, rex=0, rep=0, wide16=False,
                                     va=0x1000, size=4)
        self.assertTrue(m.sse(insn, 0x15, bytes([0xC1])))
        self.assertEqual(struct.unpack("<4I", m.xmm[0]), (12, 22, 13, 23))

    def test_unmodelled_prefixes_refused_not_misexecuted(self):
        # 0f 58 addps, f3 0f 58 addss, 0f 2e ucomiss, f2 0f 14: not the
        # double forms this evaluator models; refuse (fall through).
        for two, rep, wide16 in ((0x58, 0, False), (0x58, 0xF3, False),
                                 (0x2E, 0, False), (0x14, 0xF2, False),
                                 (0x58, 0xF2, True)):
            handled, result, m = self.run_sse(two, rep=rep, wide16=wide16)
            self.assertFalse(handled, (two, rep, wide16))
            self.assertEqual(result, (1.0, 2.0))
            self.assertEqual(m.pc, 0x1000)


if __name__ == "__main__":
    unittest.main()
