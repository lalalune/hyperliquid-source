import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_snapshot_members115 as members  # noqa: E402
import staking_validator_snapshot115 as validator  # noqa: E402

MODULES = (members, validator)
VA = 0x1000
VALUE = 0x112233445566778899AABBCCDDEEFF00


def run(mod, code, xmm1=VALUE, xmm9=0, base=None):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = mod.decode(lambda va, n: blob[:n], VA)
    emu = mod.Machine(None)
    emu.xmm[1], emu.xmm[9] = xmm1, xmm9
    emu.regs[0] = mod.HEAP_BASE if base is None else base
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = True
    emu.step(row)
    return emu, row


class MovntdqTests(unittest.TestCase):
    """MOVNTDQ (66 0F E7), non-temporal 128-bit store.

    Both tools model the neighbouring MOVDQA store (66 0F 7F),
    but the streaming form fell through as undecodable.
    Encoding verified with gcc/objdump (66 0f e7 08; REX.R
    source 66 44 0f e7 08; displacement 66 0f e7 48 10): the
    full xmm register lands in memory, byte 16 untouched,
    flags unchanged, unaligned destination rejected.
    """

    def test_store(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                emu, row = run(mod, "660fe708")
                self.assertEqual((row.op, row.size, row.b), ("movntdq", 4, ("x", 1)))
                heap = emu.memory.heap
                self.assertEqual(int.from_bytes(heap[:16], "little"), VALUE)
                self.assertEqual(heap[16], 0)
                self.assertEqual(emu.xmm[1], VALUE)
                self.assertTrue(emu.cf and emu.zf and emu.sf
                                and emu.of and emu.pf)

    def test_rex_and_displacement_forms(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                emu, _ = run(mod, "66440fe708", xmm9=VALUE ^ 1)
                self.assertEqual(int.from_bytes(emu.memory.heap[:16], "little"),
                                 VALUE ^ 1)
                emu, _ = run(mod, "660fe74810")
                self.assertEqual(int.from_bytes(emu.memory.heap[16:32], "little"),
                                 VALUE)
                self.assertEqual(emu.memory.heap[0], 0)

    def test_invalid_forms_rejected_and_sibling_ok(self):
        for mod in MODULES:
            # Register destination is #UD; bare 0F E7 is MOVNTQ
            # (MMX) and F2/F3 forms are not MOVNTDQ.
            for code in ("660fe7c8", "0fe708", "f3660fe708",
                         "66f30fe708", "f2660fe708"):
                with self.subTest(module=mod.__name__, code=code):
                    blob = bytes.fromhex(code).ljust(16, b"\x90")
                    with self.assertRaises(mod.EvidenceError):
                        mod.decode(lambda va, n: blob[:n], VA)
            with self.subTest(module=mod.__name__, code="unaligned"):
                with self.assertRaises(mod.Halt):
                    run(mod, "660fe708", base=mod.HEAP_BASE + 8)
            emu, _ = run(mod, "660f7f08")
            self.assertEqual(int.from_bytes(emu.memory.heap[:16], "little"), VALUE)


if __name__ == "__main__":
    unittest.main()
