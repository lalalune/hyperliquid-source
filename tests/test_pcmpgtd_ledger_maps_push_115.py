"""PCMPGTD (66 0F 66) in the ledger-maps and ledger-push x86 interpreters (#115).

Both table decoders modelled the packed compares PCMPEQB/PCMPEQD
(and ledger-push also PCMPGTB) but neither modelled PCMPGTD, so
every 66 0f 66 raised "unlisted opcode 0f 66". PCMPGTD compares
the four signed 32-bit lanes of the destination against the
source: an all-ones lane where dest > src, zero elsewhere. The
bare 0F 66 form is MMX and the F2/F3 forms do not exist, so both
stay refused; the legacy SSE m128 source must be 16-byte aligned.
"""
import importlib.util
import pathlib
import struct
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / f'{name}_115.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MODULES = [load('ledger_maps'), load('ledger_push')]


def lanes(*vals):
    """Four signed dwords as the [lo, hi] qword pair an xmm holds."""
    raw = struct.pack('<4i', *vals)
    return [int.from_bytes(raw[:8], 'little'), int.from_bytes(raw[8:], 'little')]


# dest > src, dest > src (both negative), equal, INT_MIN vs INT_MAX:
# signed comparison gives [ones, ones, zero, zero]; an unsigned
# compare would flip the last lane.
DEST = lanes(5, -1, 0, -2 ** 31)
SRC = lanes(3, -2, 0, 2 ** 31 - 1)
WANT = [0xFFFFFFFF_FFFFFFFF, 0]


class Pcmpgtd(unittest.TestCase):
    def run_insn(self, mod, code, xmm=None, mem=None, mem_off=0):
        ins = mod.decode_one(code + b'\x90' * 8, 0, 0x1000)
        ret = mod.decode_one(b'\xc3' + b'\x90' * 8, 0, 0x1000 + ins.size)
        m = mod.Machine(None, [ins, ret])
        for idx, val in (xmm or {}).items():
            m.xmm[idx] = list(val)
        if mem is not None:
            arena = m.arena(64)
            m.store(arena.base, 8, mem[0])
            m.store(arena.base + 8, 8, mem[1])
            m.regs[0] = arena.base + mem_off
        m.cf = m.zf = m.sf = m.of = m.pf = True
        m.run(0x1000)
        return ins, m

    def test_decode_and_signed_lane_compare(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                # pcmpgtd xmm1, xmm2
                ins, m = self.run_insn(mod, b'\x66\x0f\x66\xca',
                                       xmm={1: DEST, 2: SRC})
                self.assertEqual((ins.op, ins.ops, ins.width, ins.size),
                                 ('pcmpgtd', (('x', 1), ('x', 2)), 128, 4))
                self.assertEqual(m.xmm[1], WANT)
                self.assertEqual(m.xmm[2], SRC)  # source preserved
                # Flags are not affected by PCMPGTD.
                self.assertTrue(m.cf and m.zf and m.sf and m.of and m.pf)
                # Operand order matters: swapping dest/src inverts
                # every non-equal lane.
                _, m = self.run_insn(mod, b'\x66\x0f\x66\xca',
                                     xmm={1: SRC, 2: DEST})
                self.assertEqual(m.xmm[1], [0, 0xFFFFFFFF_00000000])

    def test_memory_source_and_rex(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                # pcmpgtd xmm1, [rax] (aligned m128)
                _, m = self.run_insn(mod, b'\x66\x0f\x66\x08',
                                     xmm={1: DEST}, mem=SRC)
                self.assertEqual(m.xmm[1], WANT)
                # REX.R/B extend both XMM operands: pcmpgtd xmm9, xmm10
                ins, m = self.run_insn(mod, b'\x66\x45\x0f\x66\xca',
                                       xmm={9: DEST, 10: SRC})
                self.assertEqual(ins.ops, (('x', 9), ('x', 10)))
                self.assertEqual(m.xmm[9], WANT)

    def test_unaligned_memory_source_faults(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                with self.assertRaises(mod.Unmodelled):
                    self.run_insn(mod, b'\x66\x0f\x66\x08',
                                  xmm={1: DEST}, mem=SRC, mem_off=1)

    def test_mandatory_prefix_required(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                # Prefix-less 0F 66 is the MMX form; F2/F3 forms do
                # not exist (F2/F3 wins over 66 in either order), and
                # F0/67 are not valid prefixes here.
                for code in (b'\x0f\x66\xca', b'\xf2\x0f\x66\xca',
                             b'\xf3\x0f\x66\xca', b'\xf2\x66\x0f\x66\xca',
                             b'\x66\xf3\x0f\x66\xca', b'\xf0\x66\x0f\x66\xca',
                             b'\x67\x66\x0f\x66\xca'):
                    with self.assertRaises(mod.EvidenceError):
                        mod.decode_one(code + b'\x90' * 8, 0, 0x1000)


if __name__ == '__main__':
    unittest.main()
