import unittest
import node115_lockwait_caller_1site_bitmapdrain as m


class TestDwEhPeEncSize(unittest.TestCase):
    def test_dw_eh_pe_fixed_width_sizes_match_lsb_spec(self):
        self.assertEqual(m.ENC_SIZE[0x00], 8)  # DW_EH_PE_absptr (x86-64)
        self.assertEqual(m.ENC_SIZE[0x02], 2)  # DW_EH_PE_udata2
        self.assertEqual(m.ENC_SIZE[0x03], 4)  # DW_EH_PE_udata4
        self.assertEqual(m.ENC_SIZE[0x04], 8)  # DW_EH_PE_udata8
        self.assertEqual(m.ENC_SIZE[0x0A], 2)  # DW_EH_PE_sdata2
        self.assertEqual(m.ENC_SIZE[0x0B], 4)  # DW_EH_PE_sdata4
        self.assertEqual(m.ENC_SIZE[0x0C], 8)  # DW_EH_PE_sdata8
        self.assertNotIn(0x01, m.ENC_SIZE)     # uleb128 is variable-length
        self.assertNotIn(0x09, m.ENC_SIZE)     # sleb128 is variable-length


if __name__ == "__main__":
    unittest.main()
