#!/usr/bin/env python3
"""Regression tests: bridge-state serializer + gov-vote codec (#115).

Bridge state: movaps/movapd alignment, f2-prefix refusal, movsd register
form, movsxd operand size, push/pop r16 slot size.
Gov vote: mandatory-prefix order (movdqa vs movdqu) alignment,
66h branch/call/ret forms fail-closed.
"""
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
for _name in ('elf_index', 'fde_extents'):
    sys.modules.setdefault(_name, types.ModuleType(_name))

import action_wire_gov_vote_codec_115 as G  # noqa: E402
import bridge_state_serializer_115 as S  # noqa: E402

ENTRY = 0x400000
SCRATCH = 0x1000_0000


class FakeImage:
    def __init__(self, code):
        self.code = code
        self.cache = {}

    def read(self, va, n):
        off = va - ENTRY
        chunk = self.code[off:off + n] if off >= 0 else b''
        return chunk + b'\xcc' * (n - len(chunk))


def run_bridge(code, regs=None, xmm=None, mem=None):
    m = S.Machine(FakeImage(code), {})
    for r, v in (regs or {}).items():
        m.regs[r] = v
    for r, v in (xmm or {}).items():
        m.xmm[r] = v
    for addr, blob in (mem or {}).items():
        m.store(addr, int.from_bytes(blob, 'little'), len(blob))
    m.run(ENTRY)
    return m


class BridgeStateTest(unittest.TestCase):
    def test_movaps_unaligned_load_and_store_refused(self):
        blob = bytes(range(16))
        with self.assertRaises(S.Reject):  # movaps xmm0, [rax] unaligned
            run_bridge(bytes.fromhex('0f2800c3'), regs={0: SCRATCH + 1},
                       mem={SCRATCH + 1: blob})
        with self.assertRaises(S.Reject):  # movapd [rax], xmm0 unaligned
            run_bridge(bytes.fromhex('660f2900c3'), regs={0: SCRATCH + 8},
                       xmm={0: 0x112233445566778899aabbccddeeff00})
        m = run_bridge(bytes.fromhex('0f2800c3'), regs={0: SCRATCH},
                       mem={SCRATCH: blob})  # aligned control
        self.assertEqual(m.xmm[0], int.from_bytes(blob, 'little'))

    def test_f2_prefix_on_non_movsd_refused(self):
        with self.assertRaises(S.Reject):  # f2 0f 28 c1
            run_bridge(bytes.fromhex('f20f28c1c3'))
        with self.assertRaises(S.Reject):  # f2 6b c0 01 imul
            run_bridge(bytes.fromhex('f26bc001c3'))

    def test_movsd_register_form_uses_xmm_and_preserves_upper(self):
        upper = 0xdeadbeefcafebabe << 64
        m = run_bridge(bytes.fromhex('f20f10c1c3'),  # movsd xmm0, xmm1
                       regs={1: 0x9999}, xmm={0: upper | 7, 1: 0x1234})
        self.assertEqual(m.xmm[0], upper | 0x1234)
        m = run_bridge(bytes.fromhex('f20f11c1c3'),  # movsd xmm1, xmm0
                       regs={1: 0x9999}, xmm={0: 0x5678, 1: upper | 7})
        self.assertEqual(m.xmm[1], upper | 0x5678)
        self.assertEqual(m.regs[1], 0x9999)  # GPR untouched
        m = run_bridge(bytes.fromhex('f20f1000c3'), regs={0: SCRATCH},
                       xmm={0: upper | 7},
                       mem={SCRATCH: (0xabcd).to_bytes(8, 'little')})
        self.assertEqual(m.xmm[0], 0xabcd)  # memory load zeroes upper

    def test_movsxd_operand_size(self):
        m = run_bridge(bytes.fromhex('6663c3c3'),  # movsxd ax, bx
                       regs={0: 0x1111111111110000, 3: 0x2222222280008001})
        self.assertEqual(m.regs[0], 0x1111111111118001)
        m = run_bridge(bytes.fromhex('63c3c3'),  # movsxd eax, ebx
                       regs={0: 0x1111111111111111, 3: 0x2222222280000001})
        self.assertEqual(m.regs[0], 0x80000001)
        m = run_bridge(bytes.fromhex('4863c3c3'),  # movsxd rax, ebx
                       regs={3: 0x80000001})
        self.assertEqual(m.regs[0], 0xffffffff80000001)

    def test_push_pop_r16_two_byte_slot(self):
        # push ax; pop bx; ret -- rbx upper 48 bits preserved
        m = run_bridge(bytes.fromhex('6650665bc3'),
                       regs={0: 0x111111111111abcd, 3: 0x2222222222220000})
        self.assertEqual(m.regs[3], 0x222222222222abcd)
        # push rax; pop rbx; ret -- 8-byte control
        m = run_bridge(bytes.fromhex('505bc3'), regs={0: 0x1122334455667788})
        self.assertEqual(m.regs[3], 0x1122334455667788)


def run_gov(code, regs=None, xmm=None, mem=None):
    m = G.Machine(FakeImage(code), {})
    for r, v in (regs or {}).items():
        m.regs[r] = v
    for r, v in (xmm or {}).items():
        m.xmm[r] = v
    for addr, blob in (mem or {}).items():
        m.store(addr, int.from_bytes(blob, 'little'), len(blob))
    m.run(ENTRY)
    return m


class GovVoteTest(unittest.TestCase):
    def test_mandatory_prefix_order_movdqa_vs_movdqu(self):
        blob = bytes(range(16))
        with self.assertRaises(G.Reject):  # f3 66 0f 6f = movdqa, unaligned
            run_gov(bytes.fromhex('f3660f6f00c3'), regs={0: SCRATCH + 1},
                    mem={SCRATCH + 1: blob})
        with self.assertRaises(G.Reject):  # 66 0f 6f = movdqa, unaligned
            run_gov(bytes.fromhex('660f6f00c3'), regs={0: SCRATCH + 8},
                    mem={SCRATCH + 8: blob})
        m = run_gov(bytes.fromhex('66f30f6f00c3'), regs={0: SCRATCH + 1},
                    mem={SCRATCH + 1: blob})  # 66 f3 = movdqu, unaligned ok
        self.assertEqual(m.xmm[0], int.from_bytes(blob, 'little'))
        m = run_gov(bytes.fromhex('660f6f00c3'), regs={0: SCRATCH},
                    mem={SCRATCH: blob})  # aligned movdqa control
        self.assertEqual(m.xmm[0], int.from_bytes(blob, 'little'))

    def test_66h_branch_call_ret_forms_refused(self):
        for code in ('66c3', '66e800000000', '66e900000000', '667400',
                     '660f8400000000', '66ffe0'):
            with self.assertRaises(G.Reject, msg=code):
                G.decode(FakeImage(bytes.fromhex(code)), ENTRY)
        # controls: plain ret / je decode and run
        self.assertEqual(G.decode(FakeImage(bytes.fromhex('c3')), ENTRY).op, 'ret')
        run_gov(bytes.fromhex('c3'))


if __name__ == '__main__':
    unittest.main()
