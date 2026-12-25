"""Byte ALU r/m8,r8 / r8,r/m8 forms in two EVM codec interpreters (#115).

Covers the node #115 bodies these tools interpret: the EVM call-outcome
codec (outcome_visitor_bytes_tagged 0x2692850, outcome_visitor_str_tagged
0x2692a20, call_outcome_msgpack_serializer 0x5af5570) and the EVM
transaction-type name codec (tx_type_visitor_bytes_tagged 0x22dc0f0 and
siblings, signed_tx_envelope_serializer 0x2336410/0x44f1bd0), whose
&[u8] visitors compare variant names byte by byte.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.ModuleType(_name))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MODULES = [_load("evm_call_outcome_codec_115"), _load("evm_tx_type_name_codec_115")]
BASE = 0x1000
DATA = 0x1000_0000


class _Image:
    def __init__(self, code):
        self._code = code + b"\xc3" + bytes(16)
        self.cache = {}

    def read(self, va, n):
        return self._code[va - BASE:va - BASE + n]


def _run(mod, code, regs=None, mem=None, cf=False):
    mach = mod.Machine(_Image(code), {})
    mach.cf = cf
    for addr, value in (mem or {}).items():
        mach.store(addr, value, 1)
    for r, v in (regs or {}).items():
        mach.regs[r] = v
    mach.run(BASE)
    return mach


class ByteAluTest(unittest.TestCase):
    def test_to_rm_and_to_reg_preserve_upper(self):
        for mod in MODULES:
            # 00 d8: add al, bl (0xf0 + 0x20 wraps, CF+ZF set, upper kept).
            m = _run(mod, b"\x00\xd8", {0: 0x11223344556677F0, 3: 0x20})
            self.assertEqual(m.regs[0], 0x1122334455667710)
            self.assertTrue(m.cf)
            self.assertFalse(m.zf)
            # 3a 03: cmp al, [rbx] -- equal bytes set ZF, al unchanged.
            m = _run(mod, b"\x3a\x03", {0: 0x41, 3: DATA}, {DATA: 0x41})
            self.assertTrue(m.zf)
            self.assertFalse(m.cf)
            self.assertEqual(m.regs[0], 0x41)
            # 38 03: cmp [rbx], al -- memory byte smaller borrows (CF).
            m = _run(mod, b"\x38\x03", {0: 0x42, 3: DATA}, {DATA: 0x41})
            self.assertTrue(m.cf)
            self.assertFalse(m.zf)
            # 32 d8: xor bl, al; 20 d8: and al, bl; 0a d8: or bl, al.
            m = _run(mod, b"\x32\xd8", {0: 0x0F, 3: 0xAABBCCDDEEFF00F0})
            self.assertEqual(m.regs[3], 0xAABBCCDDEEFF00FF)
            m = _run(mod, b"\x20\xd8", {0: 0x3C, 3: 0x0F})
            self.assertEqual(m.regs[0], 0x0C)
            self.assertFalse(m.cf or m.of)
            m = _run(mod, b"\x0a\xd8", {0: 0x0F, 3: 0xF0})
            self.assertEqual(m.regs[3], 0xFF)
            self.assertTrue(m.sf)
            # 28 03: sub [rbx], al writes only the addressed byte.
            m = _run(mod, b"\x28\x03", {0: 0x01, 3: DATA}, {DATA: 0x10, DATA + 1: 0x77})
            self.assertEqual(m.load(DATA, 1), 0x0F)
            self.assertEqual(m.load(DATA + 1, 1), 0x77)
            # 02 03: add al, [rbx]; 66 prefix does not widen a byte form.
            m = _run(mod, b"\x66\x02\x03", {0: 0x1122334455667701, 3: DATA}, {DATA: 0x02})
            self.assertEqual(m.regs[0], 0x1122334455667703)

    def test_byte_adc_sbb_consume_carry(self):
        for mod in MODULES:
            # 10 d8: adc al, bl with CF in: 0xff + 0x00 + 1 wraps to
            # 0x00 (CF+ZF set, upper accumulator bits preserved).
            m = _run(mod, b"\x10\xd8", {0: 0x11223344556677FF, 3: 0x00}, cf=True)
            self.assertEqual(m.regs[0], 0x1122334455667700)
            self.assertTrue(m.cf and m.zf)
            # 12 d8: adc bl, al without carry: 0x7f + 0x01 = 0x80 (OF+SF).
            m = _run(mod, b"\x12\xd8", {0: 0x01, 3: 0x7F})
            self.assertEqual(m.regs[3] & 0xFF, 0x80)
            self.assertTrue(m.of and m.sf)
            self.assertFalse(m.cf)
            # 18 d8: sbb al, bl with borrow in: 0x00 - 0x00 - 1 = 0xff.
            m = _run(mod, b"\x18\xd8", {0: 0x1122334455667700, 3: 0x00}, cf=True)
            self.assertEqual(m.regs[0], 0x11223344556677FF)
            self.assertTrue(m.cf)
            # 1a d8: sbb bl, al without borrow: 0x80 - 0x01 = 0x7f (OF).
            m = _run(mod, b"\x1a\xd8", {0: 0x01, 3: 0x80})
            self.assertEqual(m.regs[3] & 0xFF, 0x7F)
            self.assertTrue(m.of)
            self.assertFalse(m.cf)
            # Byte ADC/SBB refuse legacy high-byte registers too.
            with self.assertRaises(mod.Reject):
                _run(mod, b"\x10\xe0")  # adc al, ah
            with self.assertRaises(mod.Reject):
                _run(mod, b"\x18\xc4")  # sbb ah, al

    def test_rex_and_high_byte_refusal(self):
        for mod in MODULES:
            # 44 38 c0: cmp al, r8b (REX.R); 41 3a d8: cmp bl, r8b (REX.B).
            m = _run(mod, b"\x44\x38\xc0", {0: 0x05, 8: 0x05})
            self.assertTrue(m.zf)
            m = _run(mod, b"\x41\x3a\xd8", {3: 0x06, 8: 0x05})
            self.assertFalse(m.cf or m.zf)
            # 40 00 c6: add sil, al with any REX (not DH).
            m = _run(mod, b"\x40\x00\xc6", {0: 0x01, 6: 0xAABBCCDDEEFF000F})
            self.assertEqual(m.regs[6], 0xAABBCCDDEEFF0010)
            # Without REX, reg field 4 (AH) and r/m field 4..7 (AH..BH)
            # are refused, matching the existing MOV r/m8, r8 handling.
            with self.assertRaises(mod.Reject):
                _run(mod, b"\x38\xe0")  # cmp al, ah
            with self.assertRaises(mod.Reject):
                _run(mod, b"\x38\xc4")  # cmp ah, al


if __name__ == "__main__":
    unittest.main()
