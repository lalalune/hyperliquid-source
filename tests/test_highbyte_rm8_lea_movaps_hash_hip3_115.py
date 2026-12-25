"""Legacy high-byte r/m8, LEA mod=3 and MOVAPS load alignment (#115).

Encodings, by ModRM arithmetic (mod = top two bits, reg = middle
three, rm = low three).  Without a REX prefix, byte register fields
4..7 name AH/CH/DH/BH (bits 8..15), which these interpreters do not
model -- their register file only holds the low byte, so such forms
must be refused instead of silently reading/writing SPL/BPL/SIL/DIL:

* 88 c4       mov ah, al        (88 /r, rm = 4; reg field was checked)
* c6 c4 7f    mov ah, 0x7f      (c6 /0 ib, rm = 4; was unchecked)
* 0f b6 c4    movzx eax, ah     (source rm = 4; was unchecked)
* f6 c4 01    test ah, 1        (hash-quorum only; was unchecked)
* 48 8d c0    lea rax, rax      (LEA r64, m has no mod == 3 form, #UD)
* 0f 28 00    movaps xmm0, [rax]  (aligned m128 load, #GP unaligned;
  the store form already rejected misaligned addresses)

Controls: 88 d8 (mov al, bl), 40 88 c4 (mov spl, al -- any REX makes
rm = 4 the low byte SPL), c6 c0 7f, 0f b6 c0, 48 8d 03
(lea rax, [rbx]), f6 c0 01, an aligned movaps load and an unaligned
0f 10 movups load.

Machines are built with __new__ over a fake image, so no binary
bytes are needed; programs end in c3 (ret) against the sentinel
each Machine.run plants on its stack.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))

import hash_quorum_state_wire_115 as quorum  # noqa: E402
import hip3_subrecord_helpers_115 as hip3  # noqa: E402

BASE = 0x1000
SCRATCH = 0x2000_0000
VALUE = int.from_bytes(bytes(range(16)), "little")
BOTH = (quorum, hip3)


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
    m.image.reloc = {}
    m.stubs = {}
    m.regs = {n: 0 for n in range(16)}
    m.regs[0] = rax
    m.xmm = {n: 0 for n in range(16)}
    m.mem = {}
    for k, b in enumerate(bytes(range(32))):
        m.mem[SCRATCH + k] = b
    m.zf = m.cf = False
    m.of = None
    m.calls = []
    m.jumps = []
    m.log = []
    m.steps = 0
    return m


class HighByteRm8(unittest.TestCase):
    def test_high_byte_rm8_rejected_both_decoders(self):
        for mod in BOTH:
            for prog in (b"\x88\xc4", b"\xc6\xc4\x7f", b"\x0f\xb6\xc4"):
                with self.assertRaises(mod.Reject, msg=(mod.__name__, prog.hex())):
                    mod.decode(FakeImage(prog), BASE)

    def test_high_byte_test_imm8_rejected_quorum(self):
        with self.assertRaises(quorum.Reject):
            quorum.decode(FakeImage(b"\xf6\xc4\x01"), BASE)

    def test_low_byte_and_rex_controls_decode(self):
        for mod in BOTH:
            for prog in (b"\x88\xd8", b"\x40\x88\xc4", b"\xc6\xc0\x7f",
                         b"\x0f\xb6\xc0"):
                ins = mod.decode(FakeImage(prog), BASE)
                self.assertEqual(ins.length, len(prog), (mod.__name__, prog.hex()))
        ins = quorum.decode(FakeImage(b"\xf6\xc0\x01"), BASE)
        self.assertEqual(ins.length, 3)


class LeaRegisterSource(unittest.TestCase):
    def test_lea_mod3_rejected_both_decoders(self):
        for mod in BOTH:
            with self.assertRaises(mod.Reject):
                mod.decode(FakeImage(b"\x48\x8d\xc0"), BASE)

    def test_lea_memory_source_still_decodes(self):
        for mod in BOTH:
            ins = mod.decode(FakeImage(b"\x48\x8d\x03"), BASE)
            self.assertEqual(ins.op, "lea")
            self.assertEqual(ins.length, 3)


class MovapsLoadAlignment(unittest.TestCase):
    def test_movaps_unaligned_load_rejected_both(self):
        for mod in BOTH:
            m = machine(mod, b"\x0f\x28\x00\xc3", SCRATCH + 1)
            with self.assertRaises(mod.Reject):
                m.run(BASE)

    def test_movaps_aligned_load_still_runs(self):
        for mod in BOTH:
            m = machine(mod, b"\x0f\x28\x00\xc3", SCRATCH)
            m.run(BASE)
            self.assertEqual(m.xmm[0], VALUE)

    def test_movups_unaligned_load_still_runs(self):
        for mod in BOTH:
            m = machine(mod, b"\x0f\x10\x00\xc3", SCRATCH + 1)
            m.run(BASE)
            self.assertEqual(m.xmm[0], int.from_bytes(bytes(range(1, 17)), "little"))


if __name__ == "__main__":
    unittest.main()
