"""MOV r8, r/m8 (8A) in the evm block-header/wei-user-record interpreters (#115)."""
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


MODULES = [_load("evm_block_header_vec_115"), _load("evm_wei_user_record_115")]
BASE = 0x1000
DATA = 0x4000


class _Image:
    relative = {}

    def __init__(self, code):
        self._code = code + b"\xc3" + bytes(16)

    def code(self, va, size):
        return self._code[va - BASE:va - BASE + size]

    def section_of(self, va):
        return None, None


def _run(mod, code, regs=None):
    mach = mod.Machine(_Image(code))
    mach.add_region(DATA, 0x100, bytes([0x5A]))
    for r, v in (regs or {}).items():
        mach.regs[r] = v
    mach.zf, mach.sf, mach.cf, mach.pf, mach.of = True, False, True, False, True
    mach.run(BASE)
    assert (mach.zf, mach.sf, mach.cf, mach.pf, mach.of) == (True, False, True, False, True)
    return mach.regs


class Mov8aTest(unittest.TestCase):
    def test_reg_reg_preserves_upper(self):
        for mod in MODULES:
            # 8a d8: mov bl, al; only low byte of rbx changes.
            regs = _run(mod, b"\x8a\xd8", {0: 0x11223344556677A5, 3: 0xAABBCCDDEEFF0011})
            self.assertEqual(regs[3], 0xAABBCCDDEEFF00A5)
            self.assertEqual(regs[0], 0x11223344556677A5)
            # 66 prefix does not widen a byte move: 66 8a d8 still mov bl, al.
            regs = _run(mod, b"\x66\x8a\xd8", {0: 0x3C, 3: 0xAABBCCDDEEFF0011})
            self.assertEqual(regs[3], 0xAABBCCDDEEFF003C)

    def test_memory_and_rex(self):
        for mod in MODULES:
            # 8a 03: mov al, [rbx].
            regs = _run(mod, b"\x8a\x03", {0: 0x1122334455667700, 3: DATA})
            self.assertEqual(regs[0], 0x112233445566775A)
            # 44 8a c0: mov r8b, al (REX.R); 41 8a d8: mov bl, r8b (REX.B).
            regs = _run(mod, b"\x44\x8a\xc0", {0: 0x7E, 8: 0xAABBCCDDEEFF0011})
            self.assertEqual(regs[8], 0xAABBCCDDEEFF007E)
            regs = _run(mod, b"\x41\x8a\xd8", {8: 0x1234, 3: 0xAABBCCDDEEFF0011})
            self.assertEqual(regs[3], 0xAABBCCDDEEFF0034)
            # 40 8a f0: mov sil, al with any REX (not DH).
            regs = _run(mod, b"\x40\x8a\xf0", {0: 0x99, 6: 0xAABBCCDDEEFF0011})
            self.assertEqual(regs[6], 0xAABBCCDDEEFF0099)


if __name__ == "__main__":
    unittest.main()
