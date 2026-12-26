import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import twap_slice_115 as twap  # noqa: E402
import vault_withdraw_gate_115 as vault  # noqa: E402

MODULES = (twap, vault)
VA = 0x1000
VALUE = 0x112233445566778899AABBCCDDEEFF00


def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)


def run(mod, code, xmm1=VALUE, xmm9=0, offset=0):
    row = decode(mod, code)
    emu = mod.Machine(types.SimpleNamespace(blob=b""))
    emu.xmm[1], emu.xmm[9] = xmm1, xmm9
    emu.regs[0] = mod.HEAP_BASE + offset
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = True
    emu.step(row)
    return emu, row


class MovntpsMovntpdTests(unittest.TestCase):
    """MOVNTPS (0F 2B) / MOVNTPD (66 0F 2B), non-temporal stores.

    Both tools model the neighbouring MOVAPS/MOVAPD stores
    (0F 29 / 66 0F 29) as movx, but the streaming forms fell
    through as undecodable.  Encoding verified with gcc/objdump
    (0f 2b 08; 66 0f 2b 08; REX.R source 44 0f 2b 08) and the
    stored bytes natively (_mm_stream_ps/_mm_stream_pd): the
    full xmm register lands in memory, byte 16 untouched,
    flags unchanged.
    """

    def test_stores(self):
        for mod in MODULES:
            for code, op in (("0f2b08", "movntps"),
                             ("660f2b08", "movntpd")):
                with self.subTest(module=mod.__name__, code=code):
                    emu, row = run(mod, bytes.fromhex(code))
                    self.assertEqual((row.op, row.width, row.size),
                                     (op, 16, len(bytes.fromhex(code))))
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
                emu, row = run(mod, bytes.fromhex("440f2b08"),
                               xmm9=VALUE ^ 1)
                self.assertEqual(emu.memory.read(mod.HEAP_BASE, 16),
                                 VALUE ^ 1)
                emu, row = run(mod, bytes.fromhex("660f2b4810"))
                self.assertEqual(
                    emu.memory.read(mod.HEAP_BASE + 16, 16), VALUE)
                self.assertEqual(
                    emu.memory.read(mod.HEAP_BASE, 1), 0)

    def test_unaligned_destination_faults(self):
        # MOVNTPS/MOVNTPD require a 16-byte aligned destination
        # (#GP otherwise); an unaligned store must halt
        # instead of silently storing.
        for mod in MODULES:
            for code in ("0f2b08", "660f2b08"):
                for offset in (1, 8):
                    with self.subTest(module=mod.__name__, code=code,
                                      offset=offset):
                        with self.assertRaises(mod.Halt):
                            run(mod, bytes.fromhex(code), offset=offset)

    def test_invalid_forms_rejected_and_siblings_ok(self):
        for mod in MODULES:
            # Register destination is #UD; F2/F3 forms are not
            # MOVNTPS/MOVNTPD.
            for code in ("0f2bc8", "660f2bc8", "f30f2b08",
                         "f20f2b08", "f3660f2b08", "66f20f2b08"):
                with self.subTest(module=mod.__name__, code=code):
                    with self.assertRaises(mod.EvidenceError):
                        decode(mod, bytes.fromhex(code))
            for code in ("0f2908", "660f2908"):
                emu, row = run(mod, bytes.fromhex(code))
                self.assertEqual(
                    emu.memory.read(mod.HEAP_BASE, 16), VALUE)


if __name__ == "__main__":
    unittest.main()
