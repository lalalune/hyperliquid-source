import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import order_price_shape_115 as order  # noqa: E402
import quantities_price_map_115 as quantities  # noqa: E402

MODULES = (order, quantities)
MASK128 = (1 << 128) - 1
VA = 0x1000


def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)


def run(mod, code, xmm1=0, xmm0=0, xmm9=0, mem=None):
    row = decode(mod, code)
    emu = mod.Machine(types.SimpleNamespace(blob=b""))
    emu.xmm[1], emu.xmm[0], emu.xmm[9] = xmm1, xmm0, xmm9
    emu.regs[0] = mod.HEAP_BASE
    if mem is not None:
        emu.memory.put_bytes(mod.HEAP_BASE, mem.to_bytes(16, "little"))
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = emu.af = True
    emu.step(row)
    return emu, row


class PtestTests(unittest.TestCase):
    """PTEST (66 0F 38 17), SSE4.1 logical test into EFLAGS.

    Both tools model the neighbouring PAND (66 0F DB), but the
    three-byte form fell through as undecodable.  Encodings
    verified with gcc/objdump and flag results natively (with
    CF/PF/AF/ZF/SF/OF preset): ZF=(dest&src)==0,
    CF=(~dest&src)==0, OF/SF/PF/AF cleared, operands unchanged.
    """

    def test_flag_combinations(self):
        cases = ((0, 0, True, True), (MASK128, MASK128, False, True),
                 (0, MASK128, True, False), (0xF0F0, 0x0FF0, False, False),
                 (0xFF00, 0x00FF, True, False), (MASK128, 0, True, True),
                 (1 << 127, 1 << 127, False, True))
        for mod in MODULES:
            for dest, src, zf, cf in cases:
                with self.subTest(module=mod.__name__, dest=dest, src=src):
                    emu, row = run(mod, bytes.fromhex("660f3817c8"),
                                   xmm1=dest, xmm0=src)
                    self.assertEqual((row.op, row.width, row.size),
                                     ("ptest", 16, 5))
                    self.assertEqual((emu.zf, emu.cf), (zf, cf))
                    self.assertFalse(emu.of or emu.sf or emu.pf or emu.af)
                    self.assertEqual((emu.xmm[1], emu.xmm[0]), (dest, src))

    def test_memory_and_rex_forms(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                emu, _ = run(mod, bytes.fromhex("660f381708"),
                             xmm1=0xFF00, mem=0x0F00)
                self.assertEqual((emu.zf, emu.cf), (False, True))
                # REX.R extends the destination, REX.W is ignored.
                emu, row = run(mod, bytes.fromhex("66440f3817c8"),
                               xmm9=0xFF00, xmm0=0x00FF)
                self.assertEqual((emu.zf, emu.cf), (True, False))
                emu, row = run(mod, bytes.fromhex("66480f3817c8"),
                               xmm1=MASK128, xmm0=MASK128)
                self.assertEqual((row.size, emu.zf, emu.cf), (6, False, True))

    def test_invalid_prefixes_rejected_and_sibling_ok(self):
        for mod in MODULES:
            for code in ("0f3817c8", "f20f3817c8", "f30f3817c8",
                         "66f20f3817c8", "f2660f3817c8", "660f3816c8"):
                with self.subTest(module=mod.__name__, code=code):
                    with self.assertRaises(mod.EvidenceError):
                        decode(mod, bytes.fromhex(code))
            emu, row = run(mod, bytes.fromhex("660fdbc8"),
                           xmm1=0xF0F0, xmm0=0x0FF0)
            self.assertEqual(emu.xmm[1], 0x00F0)


if __name__ == "__main__":
    unittest.main()
