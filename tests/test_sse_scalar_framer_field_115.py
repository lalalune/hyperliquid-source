"""Scalar SSE widths/alignment (evm_block_header_vec_115) and rel32 field
recognition (framer_writer_names_115), node #115.

F3 0F11 / F2 0F11 are movss/movsd stores of 4/8 bytes, F2 0F10 is an
8-byte movsd load, and 0F28 movaps/movapd loads fault unaligned like
0F29 stores.  field_at must recognise every rel32/disp32 encoding:
E8/E9, 0F8x jcc, FF /2,/4,/6 slots and RIP-relative ModRM forms.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import evm_block_header_vec_115 as hdr
import framer_writer_names_115 as framer

BASE = 0x10000
SENTINEL = bytes(range(0xa0, 0xb0))


def machine(code, xmm0=0x112233445566778899aabbccddeeff00, rax=BASE):
    m = object.__new__(hdr.Machine)
    m.regs = [0] * 16
    m.regs[0] = rax
    m.xmm = [0] * 16
    m.xmm[0] = xmm0
    m.regions = [(BASE, BASE + 0x100, bytearray(SENTINEL + bytes(0xf0)))]
    m.words = {}
    m.writes = set()
    m.stubs = {}
    m.zf = m.sf = m.cf = m.pf = m.of = False
    form = hdr.decode(code + bytes(16), 0x1000)
    m.fetch = lambda va: form
    return m


class ScalarSseTests(unittest.TestCase):
    def buf(self, m):
        return bytes(m.regions[0][2][:16])

    def test_movss_store_writes_four_bytes(self):
        m = machine(bytes.fromhex('f30f1100'))  # movss [rax], xmm0
        m.step(0x1000)
        self.assertEqual(self.buf(m), bytes.fromhex('00ffeedd') + SENTINEL[4:])

    def test_movsd_store_writes_eight_bytes(self):
        m = machine(bytes.fromhex('f20f1100'))  # movsd [rax], xmm0
        m.step(0x1000)
        self.assertEqual(self.buf(m), bytes.fromhex('00ffeeddccbbaa99') + SENTINEL[8:])

    def test_movups_store_still_writes_sixteen_bytes(self):
        m = machine(bytes.fromhex('0f1100'))  # movups [rax], xmm0
        m.step(0x1000)
        self.assertEqual(self.buf(m), bytes.fromhex('00ffeeddccbbaa998877665544332211'))

    def test_movsd_load_zeroes_upper_half(self):
        m = machine(bytes.fromhex('f20f1000'))  # movsd xmm0, [rax]
        m.step(0x1000)
        self.assertEqual(m.xmm[0], int.from_bytes(SENTINEL[:8], 'little'))

    def test_movaps_load_unaligned_faults(self):
        m = machine(bytes.fromhex('0f2800'), rax=BASE + 1)  # movaps xmm0, [rax]
        with self.assertRaises(hdr.ToolError):
            m.step(0x1000)

    def test_movaps_load_aligned_ok(self):
        m = machine(bytes.fromhex('0f2800'))
        m.step(0x1000)
        self.assertEqual(m.xmm[0], int.from_bytes(SENTINEL, 'little'))


class FieldAtTests(unittest.TestCase):
    def field(self, hexs, i):
        return framer.field_at(bytes.fromhex(hexs), i)

    def test_jmp_and_jcc_rel32(self):
        self.assertEqual(self.field('e900000000', 2), (1, 'call'))
        self.assertEqual(self.field('0f8500000000', 3), (2, 'jcc'))

    def test_slot_forms(self):
        self.assertEqual(self.field('ff1500000000', 2), (2, 'slot'))  # call [rip+..]
        self.assertEqual(self.field('ff2500000000', 2), (2, 'slot'))  # jmp [rip+..]
        self.assertEqual(self.field('ff3500000000', 2), (2, 'slot'))  # push [rip+..]

    def test_rip_relative_forms(self):
        self.assertEqual(self.field('488b0500000000', 3), (3, 'rip'))   # mov rax,[rip+..]
        self.assertEqual(self.field('4c8d3d00000000', 3), (3, 'rip'))   # lea r15,[rip+..]
        self.assertEqual(self.field('483b0500000000', 3), (3, 'rip'))   # cmp rax,[rip+..]
        self.assertEqual(self.field('8b0500000000', 2), (2, 'rip'))     # mov eax,[rip+..]
        self.assertEqual(self.field('833d0000000000', 2), (2, 'rip'))   # cmp dword[rip+..],0
        self.assertEqual(self.field('0fb60500000000', 3), (3, 'rip'))   # movzx eax,byte[rip+..]

    def test_non_field_bytes(self):
        self.assertIsNone(self.field('4889d8', 2))       # mov rax, rbx
        self.assertIsNone(self.field('ff00', 1))         # inc dword [rax]
        self.assertIsNone(self.field('488b4008', 3))     # mov rax, [rax+8]


if __name__ == '__main__':
    unittest.main()
