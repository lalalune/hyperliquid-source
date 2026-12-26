import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_price_gate_115 as oi  # noqa: E402
import order_band_gates_115 as band  # noqa: E402

MODULES = (band, oi)
VA = 0x1000
VALUE = 0x112233445566778899AABBCCDDEEFF00


def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)


def run(mod, code, xmm1=VALUE, xmm9=0):
    row = decode(mod, code)
    emu = mod.Machine(types.SimpleNamespace(blob=b""))
    emu.xmm[1], emu.xmm[9] = xmm1, xmm9
    emu.regs[0] = mod.HEAP_BASE
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = True
    emu.step(row)
    return emu, row


class MovntdqTests(unittest.TestCase):
    """MOVNTDQ (66 0F E7), non-temporal 128-bit store.

    Both tools model the neighbouring MOVDQA store (66 0F 7F)
    as movx, but the streaming form fell through as
    undecodable.  Encoding verified with gcc/objdump
    (66 0f e7 08; REX.R source 66 44 0f e7 08) and the stored
    bytes natively (_mm_stream_si128): the full xmm register
    lands in memory, byte 16 untouched, flags unchanged.
    """

    def test_store(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                emu, row = run(mod, bytes.fromhex("660fe708"))
                self.assertEqual((row.op, row.width, row.size),
                                 ("movntdq", 16, 4))
                self.assertEqual(
                    emu.memory.read(mod.HEAP_BASE, 16), VALUE)
                self.assertEqual(
                    emu.memory.read(mod.HEAP_BASE + 16, 1), 0)
                self.assertEqual(emu.xmm[1], VALUE)
                self.assertTrue(emu.cf and emu.zf and emu.sf
                                and emu.of and emu.pf)

    def test_rex_and_displacement_forms(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                emu, row = run(mod, bytes.fromhex("66440fe708"),
                               xmm9=VALUE ^ 1)
                self.assertEqual(emu.memory.read(mod.HEAP_BASE, 16),
                                 VALUE ^ 1)
                emu, row = run(mod, bytes.fromhex("660fe74810"))
                self.assertEqual(
                    emu.memory.read(mod.HEAP_BASE + 16, 16), VALUE)
                self.assertEqual(
                    emu.memory.read(mod.HEAP_BASE, 1), 0)

    def test_invalid_forms_rejected_and_sibling_ok(self):
        for mod in MODULES:
            # Register destination is #UD; bare 0F E7 is MOVNTQ
            # (MMX) and F2/F3 forms are not MOVNTDQ.
            for code in ("660fe7c8", "0fe708", "f3660fe708",
                         "66f30fe708", "f2660fe708"):
                with self.subTest(module=mod.__name__, code=code):
                    with self.assertRaises(mod.EvidenceError):
                        decode(mod, bytes.fromhex(code))
            emu, row = run(mod, bytes.fromhex("660f7f08"))
            self.assertEqual(emu.memory.read(mod.HEAP_BASE, 16), VALUE)


if __name__ == "__main__":
    unittest.main()
