"""LEA mod=3 (#UD) and aligned-SSE m128 checks in the hip3 decoders (#115).

Encodings, by ModRM arithmetic (mod = top two bits, reg = middle
three, rm = low three):

* 48 8d c0 = lea rax, rax -- LEA r64, m has no register form, so
  mod == 3 is #UD.  Control: 48 8d 03 = lea rax, [rbx] (mod 0).
* 66 0f 74 00 = pcmpeqb xmm0, [rax] and 66 0f db 00 = pand xmm0,
  [rax] -- legacy-SSE m128 sources must be 16-byte aligned (#GP).
* 0f 28 00 = movaps xmm0, [rax] -- aligned load, #GP unaligned;
  control 0f 10 00 = movups xmm0, [rax] may load unaligned.

Machines are built with __new__ over a fake image, so no binary
bytes are needed; the programs end in c3 (ret) against the sentinel
each Machine.run plants on its stack.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))

import hip3_disabled_state_codec_115 as disabled  # noqa: E402
import hip3_limits_schema_codec_115 as limits  # noqa: E402

BASE = 0x1000
SCRATCH = 0x2000_0000
VALUE = int.from_bytes(bytes(range(16)), "little")


class FakeImage:
    def __init__(self, prog):
        self.prog = prog
        self.cache = {}

    def read(self, va, n):
        off = va - BASE
        chunk = self.prog[off:off + n] if 0 <= off < len(self.prog) else b""
        return chunk + b"\xcc" * (n - len(chunk))


def machine(mod, prog, rax):
    m = mod.Machine.__new__(mod.Machine)
    m.image = FakeImage(prog)
    m.stubs = {}
    m.regs = {n: 0 for n in range(16)}
    m.regs[0] = rax
    m.xmm = {n: 0 for n in range(16)}
    m.mem = {}
    m.zf = m.cf = False
    m.calls = []
    if mod is disabled:
        m.sf = m.of = False
        m.trace = []
    else:
        m.jumps = []
        m.log = []
        m.steps = 0
    return m


class LeaRegisterSource(unittest.TestCase):
    def test_lea_mod3_rejected_both_decoders(self):
        for mod in (disabled, limits):
            with self.assertRaises(mod.Reject):
                mod.decode(FakeImage(b"\x48\x8d\xc0"), BASE)

    def test_lea_memory_source_still_decodes(self):
        for mod in (disabled, limits):
            ins = mod.decode(FakeImage(b"\x48\x8d\x03"), BASE)
            self.assertEqual(ins.op, "lea")
            self.assertEqual(ins.length, 3)


class DisabledAlignedSse(unittest.TestCase):
    def test_pcmpeqb_unaligned_m128_rejected(self):
        m = machine(disabled, b"\x66\x0f\x74\x00\xc3", SCRATCH + 1)
        # Store the operand first, so the Reject below can only be
        # the alignment check, not the unset-scratch guard.
        m.store(SCRATCH + 1, VALUE, 16)
        with self.assertRaises(disabled.Reject):
            m.run(BASE)

    def test_pand_unaligned_m128_rejected(self):
        m = machine(disabled, b"\x66\x0f\xdb\x00\xc3", SCRATCH + 1)
        # Store the operand first, so the Reject below can only be
        # the alignment check, not the unset-scratch guard.
        m.store(SCRATCH + 1, VALUE, 16)
        with self.assertRaises(disabled.Reject):
            m.run(BASE)

    def test_pcmpeqb_aligned_m128_computes(self):
        m = machine(disabled, b"\x66\x0f\x74\x00\xc3", SCRATCH)
        m.store(SCRATCH, VALUE, 16)
        m.xmm[0] = VALUE
        m.run(BASE)
        self.assertEqual(m.xmm[0], (1 << 128) - 1)

    def test_pand_register_source_unaffected(self):
        # 66 0f db c1 = pand xmm0, xmm1 (mod 3): no alignment check.
        m = machine(disabled, b"\x66\x0f\xdb\xc1\xc3", SCRATCH + 1)
        m.xmm[0] = VALUE
        m.xmm[1] = (1 << 128) - 1
        m.run(BASE)
        self.assertEqual(m.xmm[0], VALUE)


class LimitsMovapsLoad(unittest.TestCase):
    def test_movaps_unaligned_load_rejected(self):
        m = machine(limits, b"\x0f\x28\x00\xc3", SCRATCH + 1)
        # Store the operand first, so the Reject below can only be
        # the alignment check, not the unset-scratch guard.
        m.store(SCRATCH + 1, VALUE, 16)
        with self.assertRaises(limits.Reject):
            m.run(BASE)

    def test_movaps_aligned_load_computes(self):
        m = machine(limits, b"\x0f\x28\x00\xc3", SCRATCH)
        m.store(SCRATCH, VALUE, 16)
        m.run(BASE)
        self.assertEqual(m.xmm[0], VALUE)

    def test_movups_unaligned_load_still_allowed(self):
        m = machine(limits, b"\x0f\x10\x00\xc3", SCRATCH + 1)
        m.store(SCRATCH + 1, VALUE, 16)
        m.run(BASE)
        self.assertEqual(m.xmm[0], VALUE)

    def test_movaps_register_source_unaffected(self):
        # 0f 28 c1 = movaps xmm0, xmm1 (mod 3): no alignment check.
        m = machine(limits, b"\x0f\x28\xc1\xc3", SCRATCH + 1)
        m.xmm[1] = VALUE
        m.run(BASE)
        self.assertEqual(m.xmm[0], VALUE)


if __name__ == "__main__":
    unittest.main()
