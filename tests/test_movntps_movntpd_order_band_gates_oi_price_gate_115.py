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


def run(mod, code, xmm1=VALUE, xmm9=0, disp=0):
    row = decode(mod, code)
    emu = mod.Machine(types.SimpleNamespace(blob=b""))
    emu.xmm[1], emu.xmm[9] = xmm1, xmm9
    emu.regs[0] = mod.HEAP_BASE
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = True
    emu.step(row)
    return emu, row


class MovntTests(unittest.TestCase):
    """MOVNTPS/MOVNTPD (0F 2B / 66 0F 2B), non-temporal 128-bit store.

    Both tools model the neighbouring MOVAPS/MOVAPD store
    (0F 29 / 66 0F 29) as movx, but the streaming form fell
    through as undecodable.  Encodings verified with
    gcc/objdump and the stored bytes natively (_mm_stream_ps /
    _mm_stream_pd): the full xmm register lands in memory,
    bytes past the 16 stored are untouched, flags unchanged.
    """

    def test_store_both_forms(self):
        for mod in MODULES:
            for code, op, size in (("0f2b08", "movntps", 3),
                                   ("660f2b08", "movntpd", 4)):
                with self.subTest(module=mod.__name__, code=code):
                    emu, row = run(mod, bytes.fromhex(code))
                    self.assertEqual((row.op, row.width, row.size),
                                     (op, 16, size))
                    self.assertEqual(
                        emu.memory.read(mod.HEAP_BASE, 16), VALUE)
                    # Byte 16 is still zero: exactly 16 bytes
                    # were stored, no wider write.
                    self.assertEqual(
                        emu.memory.read(mod.HEAP_BASE + 16, 1),
                        0)
                    self.assertEqual(emu.xmm[1], VALUE)
                    self.assertTrue(emu.cf and emu.zf and emu.sf
                                    and emu.of and emu.pf)

    def test_rex_and_displacement_forms(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                # REX.R extends the source register (xmm9).
                emu, row = run(mod, bytes.fromhex("440f2b08"),
                               xmm9=VALUE ^ 1)
                self.assertEqual(emu.memory.read(mod.HEAP_BASE, 16),
                                 VALUE ^ 1)
                # [rax+16] displacement form stores at the offset.
                emu, row = run(mod, bytes.fromhex("660f2b4810"))
                self.assertEqual(
                    emu.memory.read(mod.HEAP_BASE + 16, 16), VALUE)
                self.assertEqual(
                    emu.memory.read(mod.HEAP_BASE, 1), 0)

    def test_invalid_forms_rejected_and_sibling_ok(self):
        for mod in MODULES:
            # Register destination is #UD; F2/F3 are the scalar
            # MOVNTSD/MOVNTSS forms, not modelled here.
            for code in ("0f2bc8", "660f2bc8", "f20f2b08",
                         "f30f2b08", "66f30f2b08"):
                with self.subTest(module=mod.__name__, code=code):
                    with self.assertRaises(mod.EvidenceError):
                        decode(mod, bytes.fromhex(code))
            emu, row = run(mod, bytes.fromhex("0f2908"))
            self.assertEqual(emu.memory.read(mod.HEAP_BASE, 16), VALUE)


if __name__ == "__main__":
    unittest.main()
