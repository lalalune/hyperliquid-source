#!/usr/bin/env python3
"""SUBPS (0F 5C) in the vault-serializers/state-export-sibling-router
#115 interpreters.

The Vault serializer interpreter (node #115 tagged writer 0x44a66f0
and MessagePack writer 0x44a6a20, on the shared bole_rate evaluator)
and the state-export router interpreter (node #115 routers 0x422f320,
0x50ddcc0 and 0x4773b90, on the shared decimal_scaled_u64 evaluator)
both refused 0F 5C: the shared vector table has only the 66h subpd
form and the decimal evaluator does not model (15, 92). SUBPS
subtracts four single-precision lanes; a legacy SSE m128 operand must
be 16-byte aligned and an unknown operand keeps the result unknown.
The 66/F2/F3 forms are subpd/subsd/subss, not subps; F0 lock is #UD
and 67h truncates the effective address, so both fail closed.
"""
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_rate115 as bole  # noqa: E402
import state_export_sibling_router_115 as router  # noqa: E402
import vault_serializers_115 as vault  # noqa: E402

CODE = 0x100000
DEST = struct.pack("<4f", 5.5, -2.0, 0.0, float("inf"))
SRC = struct.pack("<4f", 1.5, 0.5, -3.0, 2.0)
EXPECT = struct.pack("<4f", 4.0, -2.5, 3.0, float("inf"))


class Image:
    def __init__(self, code):
        self.blob = code + b"\xc3" + bytes(64)

    def offset(self, va):
        return va - CODE


def run_vault(code, xmm=None, regs=None, va=CODE):
    row = bole.decode(lambda v, n: (code + b"\x90" * 16)[:n], va)
    m = vault.JumpMachine(Image(code))
    for r, v in (xmm or {}).items():
        m.xmm[r] = int.from_bytes(v, "little") if isinstance(v, bytes) else v
    for r, v in (regs or {}).items():
        m.regs[r] = v
    m.zf = m.sf = m.cf = m.of = m.pf = True
    return m, row, m.step(row)


def run_router(raw, xmm, mem=None, regs=None):
    cpu = router.cpu
    data = bytes(raw) + bytes(16)
    image = cpu.Image.__new__(cpu.Image)
    image.data, image.cache, image.slots = data, {}, {}
    insn = cpu.decode(data, 0, 0x1000)
    env = type("Env", (), {"mem": {}})()
    m = router.Rig(image, env, "A")
    m.xmm = list(xmm)
    if mem:
        m.mem.update(mem)
    for reg, value in (regs or {}).items():
        m.set_reg(reg, value)
    m.flags = [True] * 5
    m.two_byte(insn, insn.key, 32, (insn.rex & 4) << 1, 0x1000)
    return m


class SubpsTests(unittest.TestCase):
    def test_register_source_subtracts_lanes(self):
        # 0f 5c c8: subps xmm1, xmm0
        m, row, nxt = run_vault(bytes.fromhex("0f5cc8"), xmm={0: SRC, 1: DEST})
        self.assertEqual(row.op, "subps")
        self.assertEqual(nxt, CODE + 3)
        self.assertEqual(m.xmm[1].to_bytes(16, "little"), EXPECT)
        self.assertEqual(m.xmm[0].to_bytes(16, "little"), SRC)
        self.assertTrue(m.zf and m.sf and m.cf and m.of and m.pf)
        m = run_router([0x0F, 0x5C, 0xC8], [SRC, DEST] + [None] * 14)
        self.assertEqual(m.xmm[1], EXPECT)
        self.assertEqual(m.xmm[0], SRC)
        self.assertEqual(m.flags, [True] * 5)

    def test_overflow_rounds_to_signed_infinity(self):
        big = struct.pack("<4f", 3.0e38, -3.0e38, 1.0, 2.0)
        neg = struct.pack("<4f", -3.0e38, 3.0e38, 1.0, 1.0)
        expect = struct.pack("<4f", float("inf"), float("-inf"), 0.0, 1.0)
        m, _, _ = run_vault(bytes.fromhex("0f5cc8"), xmm={0: neg, 1: big})
        self.assertEqual(m.xmm[1].to_bytes(16, "little"), expect)
        m = run_router([0x0F, 0x5C, 0xC8], [neg, big] + [None] * 14)
        self.assertEqual(m.xmm[1], expect)

    def test_rex_r_destination(self):
        # 44 0f 5c c8: subps xmm9, xmm0
        m, _, nxt = run_vault(bytes.fromhex("440f5cc8"), xmm={0: SRC, 9: DEST})
        self.assertEqual(m.xmm[9].to_bytes(16, "little"), EXPECT)
        self.assertEqual(nxt, CODE + 4)
        m = run_router([0x44, 0x0F, 0x5C, 0xC8],
                       [SRC] + [None] * 8 + [DEST] + [None] * 6)
        self.assertEqual(m.xmm[9], EXPECT)

    def test_aligned_memory_source(self):
        # 0f 5c 08: subps xmm1, [rax]
        code = bytes.fromhex("0f5c08")
        row = bole.decode(lambda v, n: (code + b"\x90" * 16)[:n], CODE)
        m = vault.JumpMachine(Image(code))
        m.xmm[1] = int.from_bytes(DEST, "little")
        m.regs[0] = bole.HEAP_BASE
        m.memory.put_bytes(bole.HEAP_BASE, SRC)
        m.step(row)
        self.assertEqual(m.xmm[1].to_bytes(16, "little"), EXPECT)
        mem = {0x2000 + i: b for i, b in enumerate(SRC)}
        m = run_router([0x0F, 0x5C, 0x08], [None, DEST] + [None] * 14,
                       mem=mem, regs={0: 0x2000})
        self.assertEqual(m.xmm[1], EXPECT)

    def test_unaligned_memory_refused(self):
        with self.assertRaises(vault.Halt):
            run_vault(bytes.fromhex("0f5c08"), xmm={1: DEST},
                      regs={0: bole.HEAP_BASE + 8})
        with self.assertRaises(Exception):
            run_router([0x0F, 0x5C, 0x08], [None, DEST] + [None] * 14,
                       regs={0: 0x2001})

    def test_unknown_operand_stays_unknown(self):
        m = run_router([0x0F, 0x5C, 0xC8], [None, DEST] + [None] * 14)
        self.assertIsNone(m.xmm[1])

    def test_prefixed_forms_not_subps(self):
        # 66 0f 5c is subpd, f2 0f 5c subsd, f3 0f 5c subss in the
        # shared bole decoder; the router refuses all three. F0 lock
        # is #UD and 67h truncates the effective address.
        for hexcode, op in (("660f5cc8", "subpd"), ("f20f5cc8", "subsd"),
                            ("f30f5cc8", "subss")):
            with self.subTest(code=hexcode):
                row = bole.decode(
                    lambda v, n, c=bytes.fromhex(hexcode): (c + b"\x90" * 16)[:n],
                    CODE)
                self.assertEqual(row.op, op)
        for raw in ([0x66, 0x0F, 0x5C, 0xC8], [0xF2, 0x0F, 0x5C, 0xC8],
                    [0xF3, 0x0F, 0x5C, 0xC8], [0xF0, 0x0F, 0x5C, 0xC8],
                    [0x67, 0x0F, 0x5C, 0x08]):
            with self.subTest(raw=raw):
                with self.assertRaises(Exception):
                    run_router(raw, [SRC, DEST] + [None] * 14,
                               regs={0: 0x2000})
        for hexcode in ("f00f5cc8", "670f5c08"):
            with self.subTest(code=hexcode):
                with self.assertRaises(bole.EvidenceError):
                    bole.decode(
                        lambda v, n, c=bytes.fromhex(hexcode): (c + b"\x90" * 16)[:n],
                        CODE)


if __name__ == "__main__":
    unittest.main()
