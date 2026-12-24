"""Regression tests for Machine.cmov in the shared x86-64 integer emulator.

Intel SDM CMOVcc: temp := SRC; if the condition holds DEST := temp; otherwise,
for a 32-bit operand in 64-bit mode, DEST[63:32] := 0. A not-taken 32-bit
CMOV therefore still zero-extends its destination, a not-taken 64-bit CMOV
leaves it untouched, and a memory source is loaded (and may fault) whatever
the condition. A register source's value is unused when the condition is
false, so an unknown register source must not abort a not-taken CMOV.
"""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import evm_amount_scale as engine

UPPER = engine.MASK & ~0xffffffff


class _NoImage:
    def in_rodata(self, *args):
        return False

    def read(self, *args):
        raise engine.Unmodelled('Only synthetic RAM allowed')


def _machine(insns):
    machine = engine.Machine(insns, _NoImage(), {})
    machine.reset()
    return machine


def _cmove(dst_size, src):
    return [(0x1000, 'cmove', (('r', engine.RAX, dst_size), src), 0x1001)]


def _mem32(ea):
    return ('m', 4, None, None, 1, ea)


class CmovTests(unittest.TestCase):
    def test_not_taken_32bit_clears_stale_upper_half(self):
        # Native check on x86-64: rax=0xdeadbeefcafef00d; ZF=0; cmove eax, edx
        # leaves rax=0x00000000cafef00d.
        machine = _machine(_cmove(4, ('r', engine.RBX, 4)))
        machine.setreg(engine.RAX, 0xDEADBEEFCAFEF00D)
        machine.setreg(engine.RBX, 0x1122334455667788)
        machine.zf = False
        machine.run(0x1000, stop=(0x1001,))
        self.assertEqual(machine.regs[engine.RAX], 0xCAFEF00D)
        self.assertEqual(machine.known[engine.RAX], engine.MASK)

    def test_not_taken_64bit_leaves_destination_untouched(self):
        machine = _machine(_cmove(8, ('r', engine.RBX, 8)))
        machine.setreg(engine.RAX, 0xDEADBEEFCAFEF00D)
        machine.setreg(engine.RBX, 0x1122334455667788)
        machine.zf = False
        machine.run(0x1000, stop=(0x1001,))
        self.assertEqual(machine.regs[engine.RAX], 0xDEADBEEFCAFEF00D)
        self.assertEqual(machine.known[engine.RAX], engine.MASK)

    def test_not_taken_32bit_keeps_low_half_knowledge_and_zeroes_upper(self):
        # mov al, 5 -> only the low byte of rax is known. A not-taken 32-bit
        # cmov must not require the rest of eax, keeps bits 8..31 unknown and
        # makes the zeroed upper half known.
        machine = _machine([
            (0x1000, 'mov', (('r', engine.RAX, 1), ('i', 5)), 0x1001),
            (0x1001, 'cmove', (('r', engine.RAX, 4), ('r', engine.RBX, 4)), 0x1002),
        ])
        machine.setreg(engine.RBX, 0x11223344)
        machine.zf = False
        machine.run(0x1000, stop=(0x1002,))
        self.assertEqual(machine.regs[engine.RAX], 5)
        self.assertEqual(machine.known[engine.RAX], UPPER | 0xff)

    def test_not_taken_does_not_require_unknown_register_source(self):
        machine = _machine(_cmove(4, ('r', engine.RBX, 4)))
        machine.setreg(engine.RAX, 0xDEADBEEF)
        machine.zf = False
        machine.run(0x1000, stop=(0x1001,))
        self.assertEqual(machine.regs[engine.RAX], 0xDEADBEEF)
        self.assertEqual(machine.known[engine.RAX], engine.MASK)

    def test_not_taken_still_loads_memory_source(self):
        # The load happens whatever the condition (native check: a not-taken
        # cmove from an unmapped address raises SIGSEGV), so unmodelled memory
        # must still fail closed.
        machine = _machine(_cmove(4, _mem32(engine.RAM_BASE)))
        machine.setreg(engine.RAX, 0xDEADBEEFCAFEF00D)
        machine.zf = False
        with self.assertRaises(engine.Unmodelled):
            machine.run(0x1000, stop=(0x1001,))

    def test_not_taken_with_modelled_memory_source_zero_extends(self):
        machine = _machine(_cmove(4, _mem32(engine.RAM_BASE)))
        machine.store(engine.RAM_BASE, 4, 0xAABBCCDD)
        machine.setreg(engine.RAX, 0xDEADBEEFCAFEF00D)
        machine.zf = False
        machine.run(0x1000, stop=(0x1001,))
        self.assertEqual(machine.regs[engine.RAX], 0xCAFEF00D)
        self.assertEqual(machine.known[engine.RAX], engine.MASK)

    def test_taken_writes_source(self):
        machine = _machine(_cmove(4, ('r', engine.RBX, 4)))
        machine.setreg(engine.RAX, 0xDEADBEEFCAFEF00D)
        machine.setreg(engine.RBX, 0x1122334455667788)
        machine.zf = True
        machine.run(0x1000, stop=(0x1001,))
        self.assertEqual(machine.regs[engine.RAX], 0x55667788)
        self.assertEqual(machine.known[engine.RAX], engine.MASK)

    def test_taken_memory_source(self):
        machine = _machine(_cmove(4, _mem32(engine.RAM_BASE)))
        machine.store(engine.RAM_BASE, 4, 0xAABBCCDD)
        machine.setreg(engine.RAX, 0xDEADBEEFCAFEF00D)
        machine.zf = True
        machine.run(0x1000, stop=(0x1001,))
        self.assertEqual(machine.regs[engine.RAX], 0xAABBCCDD)

    def test_taken_with_unknown_source_still_raises(self):
        # Control: a TAKEN cmov does consume its source, so an unknown
        # source must still abort the model.
        machine = _machine(_cmove(4, ('r', engine.RBX, 4)))
        machine.setreg(engine.RAX, 0xDEADBEEF)
        machine.zf = True
        with self.assertRaises(engine.Unmodelled):
            machine.run(0x1000, stop=(0x1001,))


class SignedTests(unittest.TestCase):
    def test_exact_native_width_operands(self):
        self.assertEqual(engine.signed(0x7f, 8), 127)
        self.assertEqual(engine.signed(0xff, 8), -1)
        self.assertEqual(engine.signed(0x8000, 16), -32768)
        self.assertEqual(engine.signed(0xffffffff, 32), -1)
        self.assertEqual(engine.signed((1 << 64) - 1, 64), -1)
        self.assertEqual(engine.signed(0, 64), 0)

    def test_rejects_bool_subclass_and_out_of_width(self):
        class _Int(int):
            pass

        for val, bits in [(True, 8), (_Int(0xff), 8), (0xff, True),
                          (0xff, _Int(8)), (0x1ff, 8), (-1, 8),
                          (0x80, 7), (0x80, 0), (1.0, 8), ('255', 8)]:
            with self.assertRaisesRegex(ValueError, 'exact'):
                engine.signed(val, bits)



class DeletedFieldControls(unittest.TestCase):
    def _image(self):
        img = engine.Image.__new__(engine.Image)
        img.data = b"12345678"
        img.sec = {".text": (0x1000, 0, 8), ".rodata": (0x2000, 0, 8)}
        return img
    def test_deleted_image_fields_refused(self):
        self.assertEqual(self._image().read(0x1000, 8), b"12345678")
        self.assertEqual(self._image().off(0x1000, 8), 0)
        self.assertEqual(self._image().text(), (0x1000, b"12345678"))
        self.assertTrue(self._image().in_rodata(0x2000, 8))
        for field, call in (("data", lambda i: i.read(0x1000, 8)),
                            ("sec", lambda i: i.off(0x1000, 8)),
                            ("sec", lambda i: i.section(".text")),
                            ("data", lambda i: i.text())):
            img = self._image()
            delattr(img, field)
            with self.assertRaises(ValueError):
                call(img)



class DeletedFieldControls_pr15865(unittest.TestCase):
    def _image(self):
        img = engine.Image.__new__(engine.Image)
        img.data = bytes(0x200)
        img.sec = {".text": (0x1000, 0, 0x100),
                   ".rodata": (0x2000, 0x100, 0x100),
                   ".rela.dyn": (0, 0, 0), ".dynsym": (0, 0, 0),
                   ".dynstr": (0, 0, 0), ".got": (0x3000, 0, 0)}
        return img
    def test_deleted_image_fields_refused(self):
        self.assertEqual(self._image().off(0x1000), 0)
        self.assertEqual(self._image().read(0x1000, 4), bytes(4))
        self.assertEqual(self._image().section(".text"), (0x1000, 0, 0x100))
        self.assertEqual(self._image().text(), (0x1000, bytes(0x100)))
        self.assertTrue(self._image().in_rodata(0x2000, 4))
        self.assertEqual(self._image().slots(), {})
        self.assertEqual(self._image().relative_relocs(), {})
        for field, call in (("sec", lambda i: i.off(0x1000)),
                            ("data", lambda i: i.read(0x1000, 4)),
                            ("sec", lambda i: i.read(0x1000, 4)),
                            ("sec", lambda i: i.section(".text")),
                            ("data", lambda i: i.text()),
                            ("sec", lambda i: i.text()),
                            ("sec", lambda i: i.in_rodata(0x2000, 4)),
                            ("data", lambda i: i.slots()),
                            ("sec", lambda i: i.slots()),
                            ("data", lambda i: i.relative_relocs()),
                            ("sec", lambda i: i.relative_relocs())):
            img = self._image()
            delattr(img, field)
            with self.assertRaises(ValueError):
                call(img)

class ByteMulDivTests(unittest.TestCase):
    # mul/div r/m8 are the odd width out: AX = AL * src, and
    # AL = AX / src with AH = AX % src. RDX plays no part, unlike the
    # DX:AX / EDX:EAX / RDX:RAX forms used at wider operand sizes.

    def _run(self, mnemonic, size, rax, rbx, rdx=0xA5):
        machine = _machine([
            (0x1000, mnemonic, (('r', engine.RBX, size),), 0x1001),
        ])
        machine.setreg(engine.RAX, rax)
        machine.setreg(engine.RBX, rbx)
        machine.setreg(engine.RDX, rdx)
        machine.run(0x1000, stop=(0x1001,))
        return machine

    def test_byte_mul_writes_ah_not_dl(self):
        machine = self._run('mul', 1, 0xDEADBEEF00001234, 0x10)
        self.assertEqual(machine.regs[engine.RAX], 0xDEADBEEF00000340)
        self.assertEqual(machine.regs[engine.RDX], 0xA5)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.of)

    def test_byte_mul_small_clears_cf_of(self):
        machine = self._run('mul', 1, 0x123403, 4)
        self.assertEqual(machine.regs[engine.RAX], 0x12000C)
        self.assertEqual(machine.regs[engine.RDX], 0xA5)
        self.assertFalse(machine.cf)
        self.assertFalse(machine.of)

    def test_byte_div_reads_ax_and_writes_ah(self):
        machine = self._run('div', 1, 0xDEADBEEF00000105, 16)
        self.assertEqual(machine.regs[engine.RAX], 0xDEADBEEF00000510)
        self.assertEqual(machine.regs[engine.RDX], 0xA5)

    def test_byte_div_faults_raise(self):
        with self.assertRaises(engine.Unmodelled):
            self._run('div', 1, 0x0105, 0)
        with self.assertRaises(engine.Unmodelled):
            self._run('div', 1, 0x0100, 1)

    def test_word_mul_div_still_use_dx_ax(self):
        machine = self._run('mul', 2, 0x1234, 0x10, rdx=0)
        self.assertEqual(machine.regs[engine.RAX] & 0xFFFF, 0x2340)
        self.assertEqual(machine.regs[engine.RDX] & 0xFFFF, 0x1)
        machine = self._run('div', 2, 5, 16, rdx=1)
        self.assertEqual(machine.regs[engine.RAX] & 0xFFFF, 0x1000)
        self.assertEqual(machine.regs[engine.RDX] & 0xFFFF, 5)


if __name__ == '__main__':
    unittest.main()
