import importlib.util, os, pathlib, unittest
TOOL = "footer_magic_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)
class T(unittest.TestCase):
    def test_rebound_block_legacy_rewrites_decode_gate(self):
        # BLOCK_LEGACY is a pinned .rodata magic; rebinding the
        # public name must not make decode_gate accept an arbitrary
        # trailing qword as the legacy magic.
        original = m.BLOCK_LEGACY
        current = m.BLOCK_CURRENT
        try:
            m.BLOCK_LEGACY = 0x1234
            self.assertEqual(m.decode_gate(0x1234, current),
                             (False, None, None, "error"))
        finally:
            m.BLOCK_LEGACY = original
    def test_well_formed_control(self):
        self.assertEqual(m.decode_gate(m.BLOCK_LEGACY, m.BLOCK_CURRENT),
                         (True, m.BLOCK_CURRENT, 5, "decode48"))
        self.assertEqual(m.decode_gate(m.PAIR2_WRITTEN, m.PAIR2_CURRENT),
                         (True, m.PAIR2_CURRENT, 0, "decode48"))
        footer = m.build_footer(0, 0, m.BLOCK_CURRENT, (0, 0), (0, 0))
        self.assertEqual(len(footer), 48)
        self.assertEqual(int.from_bytes(footer[40:], "little"),
                         m.BLOCK_LEGACY)
