import importlib.util, os, pathlib, unittest
TOOL = "record_fill_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_masks_narrow_gate_and_copied_qwords(self):
        src = {0xD8: 0x123, 0x40: 7}
        dst = {0x134: 1, 0x58: 0, 0x7C: 0, 0x7F: 0, 0x70: 0,
               0x7D: 0, 0x60: 0}
        orig = (m.MASK8, m.MASK32, m.MASK64)
        m.MASK8 = m.MASK32 = m.MASK64 = 0
        try:
            m.record_fill(src, dst, 0x456,
                          lambda fam, d: 0x100000005)
        finally:
            m.MASK8, m.MASK32, m.MASK64 = orig
        self.assertEqual(dst[0x58], 0x123)
        self.assertEqual(dst[0x70], 0x456)
        self.assertEqual(dst[0x60], 5)
        self.assertEqual(dst[0x7D], 1)
    def test_well_formed_control(self):
        src = {0xD8: 9, 0x40: 7}
        dst = {0x134: 0, 0x58: 0, 0x7C: 0, 0x7F: 0, 0x70: 0}
        out = m.record_fill(src, dst, 11, None)
        self.assertIs(out, dst)
        self.assertEqual((dst[0x58], dst[0x7C], dst[0x7F], dst[0x70]),
                         (9, 1, 1, 11))
