import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hash_quorum_state_wire_115 as quorum  # noqa: E402
import hip3_limits_schema_codec_115 as hip3  # noqa: E402

MODULES = (quorum, hip3)
VA = 0x1000
SCRATCH = 0x1000_0000
VALUE = 0x1122334455667788


class FakeImage:
    def __init__(self, code):
        self.blob = (code + b"\xc3").ljust(32, b"\x90")
        self.cache = {}

    def read(self, va, n):
        return self.blob[va - VA:va - VA + n]


def decode(mod, code):
    return mod.decode(FakeImage(code), VA)


def run(mod, code, reg=1, value=VALUE):
    img = FakeImage(code)
    emu = mod.Machine(img, {})
    emu.regs[0] = SCRATCH
    emu.regs[reg] = value
    emu.zf = emu.cf = True
    emu.run(VA)
    return emu


class MovntiTests(unittest.TestCase):
    """MOVNTI (0F C3 /r), non-temporal integer store.

    Both tools model the neighbouring plain store MOV r/m, r
    (89 /r) but the streaming form fell through as an
    unsupported opcode.  Encoding verified with gcc/objdump:
    movnti %ecx,(%rax) = 0f c3 08, movnti %rcx,(%rax) =
    48 0f c3 08, movnti %r9d,0x10(%rax) = 44 0f c3 48 10.
    The store writes exactly the operand width, leaves the
    source register and flags untouched.
    """

    def test_store32_and_store64(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__, form="m32"):
                emu = run(mod, bytes.fromhex("0fc308"))
                self.assertEqual(
                    int.from_bytes(bytes(emu.mem[SCRATCH + k]
                                         for k in range(4)), "little"),
                    VALUE & 0xFFFFFFFF)
                self.assertNotIn(SCRATCH + 4, emu.mem)
                self.assertEqual(emu.regs[1], VALUE)
                self.assertTrue(emu.zf and emu.cf)
            with self.subTest(module=mod.__name__, form="m64"):
                emu = run(mod, bytes.fromhex("480fc308"))
                self.assertEqual(
                    int.from_bytes(bytes(emu.mem[SCRATCH + k]
                                         for k in range(8)), "little"),
                    VALUE)
                self.assertNotIn(SCRATCH + 8, emu.mem)
                self.assertTrue(emu.zf and emu.cf)

    def test_rex_r_and_displacement(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                row = decode(mod, bytes.fromhex("440fc34810"))
                self.assertEqual((row.op, row.reg, row.size, row.length),
                                 ("mov", 9, 4, 5))
                emu = run(mod, bytes.fromhex("440fc34810"),
                          reg=9, value=VALUE ^ 1)
                self.assertEqual(
                    int.from_bytes(bytes(emu.mem[SCRATCH + 16 + k]
                                         for k in range(4)), "little"),
                    (VALUE ^ 1) & 0xFFFFFFFF)
                self.assertNotIn(SCRATCH, emu.mem)

    def test_invalid_forms_rejected_and_sibling_ok(self):
        for mod in MODULES:
            # Register destination is #UD; 66h/F2/F3 forms are
            # not the modelled MOVNTI m32/m64.
            for code in ("0fc3c8", "660fc308", "f20fc308",
                         "f30fc308"):
                with self.subTest(module=mod.__name__, code=code):
                    with self.assertRaises(mod.Reject):
                        decode(mod, bytes.fromhex(code))
            emu = run(mod, bytes.fromhex("8908"))  # mov [rax], ecx
            self.assertEqual(
                int.from_bytes(bytes(emu.mem[SCRATCH + k]
                                     for k in range(4)), "little"),
                VALUE & 0xFFFFFFFF)


if __name__ == "__main__":
    unittest.main()
