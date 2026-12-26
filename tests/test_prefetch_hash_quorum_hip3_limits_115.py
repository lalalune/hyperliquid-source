import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hash_quorum_state_wire_115 as quorum  # noqa: E402
import hip3_limits_schema_codec_115 as limits  # noqa: E402

MODULES = (quorum, limits)
VA = 0x1000
SCRATCH = 0x1000_0000


class FakeImage:
    def __init__(self, code):
        self.blob = (code + b"\xc3").ljust(32, b"\x90")
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return self.blob[va - VA:va - VA + n]


def decode(mod, code):
    return mod.decode(FakeImage(code), VA)


class PrefetchTests(unittest.TestCase):
    """PREFETCHNTA/T0/T1/T2 (0F 18 /0-/3).

    Encoding verified with gcc/objdump: prefetchnta (%rax) =
    0f 18 00, prefetcht0 (%rax) = 0f 18 08, prefetcht1 (%rax) =
    0f 18 10, prefetcht2 0x18(%rbx) = 0f 18 5b 18.  Both tools
    raised unsupported opcode 0xf18.  A prefetch is a cache hint:
    it must decode with the right length, execute without
    touching registers, memory or flags, and the register form
    plus reserved /4-/7 hints stay refused.
    """

    def test_decode_hints(self):
        cases = (("0f1800", "prefetchnta", 3), ("0f1808", "prefetcht0", 3),
                 ("0f1810", "prefetcht1", 3), ("0f185b18", "prefetcht2", 4))
        for mod in MODULES:
            for code, ext, length in cases:
                with self.subTest(module=mod.__name__, code=code):
                    ins = decode(mod, bytes.fromhex(code))
                    self.assertEqual((ins.op, ins.ext, ins.length),
                                     ("nop", ext, length))
                    self.assertEqual(ins.rm[0], "mem")

    def test_execute_is_noop(self):
        # prefetcht0 (%rax); prefetcht2 0x18(%rbx); ret -- even an
        # unmapped hint address must not fault or change state.
        code = bytes.fromhex("0f1808" "0f185b18")
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                emu = mod.Machine(FakeImage(code), {})
                emu.regs[0] = SCRATCH
                emu.regs[3] = 0x4141_4141
                emu.zf = emu.cf = True
                emu.run(VA)
                self.assertEqual(emu.regs[0], SCRATCH)
                self.assertEqual(emu.regs[3], 0x4141_4141)
                self.assertTrue(emu.zf and emu.cf)
                self.assertEqual(
                    {a: b for a, b in emu.mem.items()
                     if a < mod.STACK_TOP - 0x1000}, {})

    def test_refused_forms(self):
        for mod in MODULES:
            for code in ("0f18c0",   # register form
                         "0f1820",   # reserved /4 hint
                         "0f1838",   # reserved /7 hint
                         "660f1800",  # 66h prefix
                         "f20f1800",  # F2 prefix
                         "f30f1800"):  # F3 prefix
                with self.subTest(module=mod.__name__, code=code):
                    with self.assertRaises(mod.Reject):
                        decode(mod, bytes.fromhex(code))


if __name__ == "__main__":
    unittest.main()
