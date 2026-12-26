"""CBW/CWDE/CDQE (98) and CWD/CDQ/CQO (99) in the re015_btreeset_u32_115/re015_rmp_vecdeque_u64_115/re015_signed_action_rmp_115/re11_arith_exp_bitwise115/re11_blockhash_create115 interpreters (#115)."""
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


MODULES = [_load("re015_btreeset_u32_115"), _load("re015_rmp_vecdeque_u64_115"), _load("re015_signed_action_rmp_115"), _load("re11_arith_exp_bitwise115"), _load("re11_blockhash_create115")]
BASE = 0x1000


class _Image:
    relative = {}

    def __init__(self, code):
        self._code = code + b"\xc3" + bytes(16)

    def code(self, va, size):
        return self._code[va - BASE:va - BASE + size]

    def section_of(self, va):
        return None, None


def _run(mod, code, rax=0, rdx=0):
    mach = mod.Machine(_Image(code))
    mach.regs[0] = rax
    mach.regs[2] = rdx
    mach.zf, mach.sf, mach.cf, mach.pf, mach.of = True, False, True, False, True
    mach.run(BASE)
    assert (mach.zf, mach.sf, mach.cf, mach.pf, mach.of) == (True, False, True, False, True)
    return mach.regs[0], mach.regs[2]


class CbwCwdTest(unittest.TestCase):
    def test_cbw_cwde_cdqe(self):
        for mod in MODULES:
            # 66 98: AX = sign-extend(AL); upper rax bits preserved.
            self.assertEqual(_run(mod, b"\x66\x98", rax=0x1122334455667780)[0],
                             0x112233445566FF80)
            self.assertEqual(_run(mod, b"\x66\x98", rax=0x112233445566777F)[0],
                             0x112233445566007F)
            # 98: EAX = sign-extend(AX); upper 32 bits zeroed.
            self.assertEqual(_run(mod, b"\x98", rax=0x1122334455668000)[0], 0xFFFF8000)
            self.assertEqual(_run(mod, b"\x98", rax=0x1122334455667FFF)[0], 0x00007FFF)
            # 48 98: RAX = sign-extend(EAX); 66 before REX.W still CDQE.
            self.assertEqual(_run(mod, b"\x48\x98", rax=0x1122334480000000)[0],
                             0xFFFFFFFF80000000)
            self.assertEqual(_run(mod, b"\x66\x48\x98", rax=0x112233447FFFFFFF)[0],
                             0x000000007FFFFFFF)

    def test_cwd_cdq_cqo(self):
        for mod in MODULES:
            # 66 99: DX = sign fill from AX; AX and upper rdx preserved.
            self.assertEqual(_run(mod, b"\x66\x99", rax=0x8000, rdx=0x1122334455667788),
                             (0x8000, 0x112233445566FFFF))
            self.assertEqual(_run(mod, b"\x66\x99", rax=0x7FFF, rdx=0x1122334455667788),
                             (0x7FFF, 0x1122334455660000))
            # 99: EDX = sign fill from EAX; upper 32 bits of rdx zeroed.
            self.assertEqual(_run(mod, b"\x99", rax=0x80000000, rdx=0x1122334455667788)[1],
                             0xFFFFFFFF)
            self.assertEqual(_run(mod, b"\x99", rax=0x7FFFFFFF, rdx=0x1122334455667788)[1], 0)
            # 48 99: RDX = sign fill from RAX; 66 before REX.W still CQO.
            self.assertEqual(_run(mod, b"\x48\x99", rax=0x8000000000000000)[1],
                             0xFFFFFFFFFFFFFFFF)
            self.assertEqual(_run(mod, b"\x66\x48\x99", rax=0x7FFFFFFFFFFFFFFF)[1], 0)


if __name__ == "__main__":
    unittest.main()
