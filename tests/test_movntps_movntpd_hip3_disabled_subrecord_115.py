import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hip3_disabled_state_codec_115 as disabled  # noqa: E402
import hip3_subrecord_helpers_115 as subrecord  # noqa: E402

MODULES = (disabled, subrecord)
VA = 0x1000
SCRATCH = 0x1000_0000
VALUE = 0x00112233445566778899aabbccddeeff


class FakeImage:
    def __init__(self, code):
        self.blob = (code + b"\xc3").ljust(32, b"\x90")
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return self.blob[va - VA:va - VA + n]


def decode(mod, code):
    return mod.decode(FakeImage(code), VA)


def run(mod, code, xmm=1, base=SCRATCH):
    emu = mod.Machine(FakeImage(code), {})
    emu.regs[0] = base
    emu.xmm[xmm] = VALUE
    emu.zf = emu.cf = True
    emu.run(VA)
    return emu


def stored(emu, addr):
    return int.from_bytes(bytes(emu.mem[addr + k] for k in range(16)),
                          "little")


class MovntpsMovntpdTests(unittest.TestCase):
    """MOVNTPS (0F 2B /r) and MOVNTPD (66 0F 2B /r).

    Both tools model the neighbouring MOVUPS store (0F 11 /r)
    but the non-temporal siblings fell through as unsupported
    opcode 0xf2b.  Encoding verified with gcc/objdump:
    movntps %xmm1,(%rax) = 0f 2b 08,
    movntpd %xmm2,0x10(%rax) = 66 0f 2b 50 10.
    The store writes exactly 16 bytes, leaves the source
    register and flags untouched, and a misaligned or
    register destination faults.
    """

    def test_movntps_store(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                row = decode(mod, bytes.fromhex("0f2b08"))
                self.assertEqual((row.op, row.reg, row.size, row.length),
                                 ("movups_store", 1, 16, 3))
                emu = run(mod, bytes.fromhex("0f2b08"))
                self.assertEqual(stored(emu, SCRATCH), VALUE)
                self.assertNotIn(SCRATCH + 16, emu.mem)
                self.assertEqual(emu.xmm[1], VALUE)
                self.assertTrue(emu.zf and emu.cf)

    def test_movntpd_displacement(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                row = decode(mod, bytes.fromhex("660f2b5010"))
                self.assertEqual((row.op, row.reg, row.size, row.length),
                                 ("movups_store", 2, 16, 5))
                emu = run(mod, bytes.fromhex("660f2b5010"), xmm=2)
                self.assertEqual(stored(emu, SCRATCH + 16), VALUE)
                self.assertNotIn(SCRATCH, emu.mem)
                self.assertTrue(emu.zf and emu.cf)

    def test_invalid_forms_and_sibling_ok(self):
        for mod in MODULES:
            # Register destination is #UD; F2/F3 forms are not
            # MOVNTPS/MOVNTPD.
            for code in ("0f2bc8", "660f2bc8", "f20f2b08", "f30f2b08"):
                with self.subTest(module=mod.__name__, code=code):
                    with self.assertRaises(mod.Reject):
                        decode(mod, bytes.fromhex(code))
            # Misaligned m128 destination is #GP.
            with self.subTest(module=mod.__name__, code="misaligned"):
                with self.assertRaises(mod.Reject):
                    run(mod, bytes.fromhex("0f2b08"), base=SCRATCH + 8)
            emu = run(mod, bytes.fromhex("0f1108"))  # movups [rax], xmm1
            self.assertEqual(stored(emu, SCRATCH), VALUE)


if __name__ == "__main__":
    unittest.main()
