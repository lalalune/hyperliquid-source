import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import send_to_evm_data_json_115 as send  # noqa: E402
import vault_move_115 as vault  # noqa: E402

MODULES = (send, vault)
VA = 0x1000
HEAP = 0x200000
VALUE = 0x112233445566778899AABBCCDDEEFF00


def run(mod, code, xmm1=VALUE, xmm9=0, base=HEAP):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    image = types.SimpleNamespace(code=lambda va, n: blob[va - VA:va - VA + n])
    emu = mod.Machine(image)
    buf = emu.add_region(HEAP, 0x1000)
    emu.xmm[1], emu.xmm[9] = xmm1, xmm9
    emu.regs[0] = base
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = True
    emu.step(VA)
    return emu, buf


class MovntdqTests(unittest.TestCase):
    """MOVNTDQ (66 0F E7), non-temporal 128-bit store.

    Both tools model the neighbouring MOVDQA store (66 0F 7F),
    but the streaming form fell through as an unsupported
    opcode.  Encoding verified with gcc/objdump (66 0f e7 08;
    REX.R source 66 44 0f e7 08; displacement 66 0f e7 48 10):
    the full xmm register lands in memory, byte 16 untouched,
    flags unchanged, unaligned destination rejected like MOVDQA.
    """

    def test_store(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                form = mod.decode(bytes.fromhex("660fe708").ljust(16, b"\x90"), VA)
                self.assertEqual((form["op"], form["len"], form["reg"]),
                                 (0x0FE7, 4, 1))
                emu, buf = run(mod, "660fe708")
                self.assertEqual(int.from_bytes(buf[:16], "little"), VALUE)
                self.assertEqual(buf[16], 0)
                self.assertEqual(emu.xmm[1], VALUE)
                self.assertTrue(emu.cf and emu.zf and emu.sf
                                and emu.of and emu.pf)

    def test_rex_and_displacement_forms(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                emu, buf = run(mod, "66440fe708", xmm9=VALUE ^ 1)
                self.assertEqual(int.from_bytes(buf[:16], "little"), VALUE ^ 1)
                emu, buf = run(mod, "660fe74810")
                self.assertEqual(int.from_bytes(buf[16:32], "little"), VALUE)
                self.assertEqual(buf[0], 0)

    def test_invalid_forms_rejected_and_sibling_ok(self):
        for mod in MODULES:
            # Register destination is #UD; bare 0F E7 is MOVNTQ
            # (MMX) and F2/F3 forms are not MOVNTDQ.
            for code in ("660fe7c8", "0fe708", "f3660fe708",
                         "66f30fe708", "f2660fe708"):
                with self.subTest(module=mod.__name__, code=code):
                    with self.assertRaises(mod.ToolError):
                        mod.decode(bytes.fromhex(code).ljust(16, b"\x90"), VA)
            with self.subTest(module=mod.__name__, code="unaligned"):
                with self.assertRaises(mod.ToolError):
                    run(mod, "660fe708", base=HEAP + 8)
            emu, buf = run(mod, "660f7f08")
            self.assertEqual(int.from_bytes(buf[:16], "little"), VALUE)


if __name__ == "__main__":
    unittest.main()
