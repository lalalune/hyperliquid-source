import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def step(m, raw):
    data = bytes(raw) + bytes(16)
    return m.step(x86_115.decode(lambda va, n: data[va:va + n], 0))


class BtZfUndefinedTests(unittest.TestCase):
    def test_bt_family_voids_zf_but_defines_cf(self):
        # BT/BTS/BTR/BTC define only CF; OF/SF/ZF/AF/PF are undefined
        # (Intel SDM), so a following je/sete must refuse the stale ZF.
        for raw, expected_rax in (
            ([0x0F, 0xA3, 0xC8], 0b1000),  # bt eax, ecx
            ([0x0F, 0xAB, 0xC8], 0b1010),  # bts eax, ecx
            ([0x0F, 0xB3, 0xC8], 0b1000),  # btr eax, ecx
            ([0x0F, 0xBB, 0xC8], 0b1010),  # btc eax, ecx
            ([0x0F, 0xBA, 0xE0, 0x01], 0b1000),  # bt eax, 1
        ):
            m = x86_115.Machine(None)
            m.regs[x86_115.RAX] = 0b1000
            m.regs[x86_115.RCX] = 1
            m.zf = True  # stale, modeled ZF from an earlier cmp/test
            step(m, raw)
            self.assertEqual(m.regs[x86_115.RAX], expected_rax, raw)
            self.assertFalse(m.cf, raw)  # selected bit 1 was clear
            self.assertNotIn("cf", m.unsupported_flags, raw)
            self.assertIn("zf", m.unsupported_flags, raw)
            with self.assertRaises(x86_115.Halt, msg=str(raw)):
                m.condition(0x4)  # je reads ZF

    def test_cf_zero_case(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0b1010
        m.regs[x86_115.RCX] = 1
        step(m, [0x0F, 0xA3, 0xC8])  # bt eax, ecx: bit 1 set
        self.assertTrue(m.cf)
        self.assertIn("zf", m.unsupported_flags)


if __name__ == "__main__":
    unittest.main()
