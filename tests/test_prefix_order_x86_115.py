import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class PrefixOrderTests(unittest.TestCase):
    def test_last_of_f2_f3_wins(self):
        # F2 F3 0F 10 is MOVSS (last prefix F3), F3 F2 0F 10 is MOVSD.
        self.assertEqual(
            x86_115.decode(window([0xF2, 0xF3, 0x0F, 0x10, 0xC1]), 0).op,
            "movss")
        self.assertEqual(
            x86_115.decode(window([0xF3, 0xF2, 0x0F, 0x10, 0xC1]), 0).op,
            "movsd")

    def test_movss_after_f2_f3_preserves_upper_bits(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = 0xAAAAAAAAAAAAAAAA_BBBBBBBBBBBBBBBB
        machine.xmm[1] = 0x1111111111111111_2222222222222222
        machine.step(x86_115.decode(
            window([0xF2, 0xF3, 0x0F, 0x10, 0xC1]), 0))
        self.assertEqual(machine.xmm[0],
                         0xAAAAAAAAAAAAAAAA_BBBBBBBB22222222)

    def test_rex_before_legacy_prefix_is_ignored(self):
        # 48 66 89 C0: the 66 after REX cancels it, so this is
        # MOV AX, AX (16-bit), not an undecodable opcode.
        row = x86_115.decode(window([0x48, 0x66, 0x89, 0xC0]), 0)
        self.assertEqual((row.op, row.width, row.size), ("mov", 2, 4))
        machine = x86_115.Machine(None)
        machine.regs[0] = 0x1122334455667788
        machine.step(row)
        self.assertEqual(machine.regs[0], 0x1122334455667788)

    def test_last_rex_wins(self):
        # 48 49 89 C0: only the last REX (49 = REX.WB) applies,
        # so this is MOV R8, RAX.
        row = x86_115.decode(window([0x48, 0x49, 0x89, 0xC0]), 0)
        self.assertEqual((row.op, row.width, row.a), ("mov", 8, ("r", 8)))
        machine = x86_115.Machine(None)
        machine.regs[0] = 0x1122334455667788
        machine.step(row)
        self.assertEqual(machine.regs[8], 0x1122334455667788)

    def test_ds_es_segment_overrides_ignored_in_64_bit(self):
        for prefix in (0x3E, 0x26, 0x2E):
            row = x86_115.decode(window([prefix, 0x89, 0xC0]), 0)
            self.assertEqual((row.op, row.width), ("mov", 4), hex(prefix))

    def test_rex_after_legacy_prefix_still_applies(self):
        row = x86_115.decode(window([0x66, 0x48, 0x89, 0xC0]), 0)
        self.assertEqual((row.op, row.width), ("mov", 8))


if __name__ == "__main__":
    unittest.main()
