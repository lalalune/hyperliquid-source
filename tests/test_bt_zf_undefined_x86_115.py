import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def machine():
    m = x86_115.Machine(None)
    # Start from a state where ZF is defined, as after a cmp/test, so a
    # stale ZF would be silently consumable if BT failed to void it.
    m.zf = True
    m.unsupported_flags.discard("zf")
    return m


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


class BtZfUndefinedTests(unittest.TestCase):
    def test_decode_bt_family(self):
        for raw, op in (([0x0F, 0xA3, 0xC1], "bt"),    # bt ecx, eax
                        ([0x0F, 0xAB, 0xC1], "btsr"),  # bts ecx, eax
                        ([0x0F, 0xB3, 0xC1], "btr"),   # btr ecx, eax
                        ([0x0F, 0xBB, 0xC1], "btc"),   # btc ecx, eax
                        ([0x0F, 0xBA, 0xE0, 0x03], "bt")):  # bt eax, 3
            row = x86_115.decode(window(raw), 0)
            self.assertEqual(row.op, op, raw)

    def test_bt_voids_zf_but_defines_cf(self):
        m = machine()
        m.regs[x86_115.RAX] = 0b1000
        step(m, [0x0F, 0xBA, 0xE0, 0x03])  # bt eax, 3: bit set
        self.assertTrue(m.cf)
        self.assertNotIn("cf", m.unsupported_flags)
        # ZF (and OF/SF/PF/AF) are undefined after BT: consuming the
        # stale ZF=True via JE must refuse, not branch on it.
        self.assertIn("zf", m.unsupported_flags)
        for flag in ("of", "sf", "pf", "af"):
            self.assertIn(flag, m.unsupported_flags)
        with self.assertRaises(x86_115.Halt):
            m.condition(4)  # je
        # CF is the one defined flag and stays readable (jb taken).
        self.assertTrue(m.condition(2))

    def test_bt_clear_bit_cf_zero_zf_still_void(self):
        m = machine()
        m.zf = False
        m.regs[x86_115.RAX] = 0b1000
        step(m, [0x0F, 0xBA, 0xE0, 0x02])  # bt eax, 2: bit clear
        self.assertFalse(m.cf)
        self.assertIn("zf", m.unsupported_flags)
        with self.assertRaises(x86_115.Halt):
            m.condition(5)  # jne must not read the stale ZF=False

    def test_bts_btr_btc_mutate_and_void_zf(self):
        cases = (
            ([0x0F, 0xBA, 0xE8, 0x03], 0, 0b1000, False),   # bts eax, 3
            ([0x0F, 0xBA, 0xF0, 0x03], 0b1000, 0, True),    # btr eax, 3
            ([0x0F, 0xBA, 0xF8, 0x03], 0b1000, 0, True),    # btc eax, 3
            ([0x0F, 0xBA, 0xF8, 0x03], 0, 0b1000, False),   # btc eax, 3
        )
        for raw, before, after, cf in cases:
            m = machine()
            m.regs[x86_115.RAX] = before
            step(m, raw)
            self.assertEqual(m.regs[x86_115.RAX], after, raw)
            self.assertEqual(m.cf, cf, raw)
            self.assertIn("zf", m.unsupported_flags, raw)

    def test_register_index_form_voids_zf(self):
        m = machine()
        m.regs[x86_115.RAX] = 5
        m.regs[x86_115.RCX] = 1 << 5
        step(m, [0x0F, 0xA3, 0xC1])  # bt ecx, eax
        self.assertTrue(m.cf)
        self.assertIn("zf", m.unsupported_flags)

    def test_sete_after_bt_refuses(self):
        m = machine()
        m.regs[x86_115.RAX] = 1
        step(m, [0x0F, 0xBA, 0xE0, 0x00])  # bt eax, 0
        with self.assertRaises(x86_115.Halt):
            step(m, [0x0F, 0x94, 0xC1])  # sete cl


if __name__ == "__main__":
    unittest.main()
