import importlib.util, os, pathlib, unittest
TOOL = "chrootfs_group_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_layout_constants(self):
        orig_sso, orig_size = m.SSO_LIMIT, m.ELEMENT_SIZE
        m.SSO_LIMIT, m.ELEMENT_SIZE = 100, 7
        try:
            group = m.OptionGroup("x" * 16, 0x30, 0x6505240, 1)
            vec = m.GroupVector()
            vec.register("a", 0x20, 0x65051E0, None)
            heap_backed = group.heap_backed
            element_bytes = group.element_bytes
            byte_size = vec.byte_size
        finally:
            m.SSO_LIMIT, m.ELEMENT_SIZE = orig_sso, orig_size
        self.assertTrue(heap_backed)
        self.assertEqual(element_bytes, 0x30)
        self.assertEqual(byte_size, 0x30)

    def test_well_formed_control(self):
        vec = m.build_chrootfs()
        self.assertEqual(vec.size, 2)
        self.assertEqual(vec.capacity, 2)
        self.assertEqual([g.name for g in vec.groups], ["", "chroot_dir"])
        self.assertFalse(vec.groups[1].heap_backed)
        self.assertEqual(vec.groups[1].element_bytes, 0x30)
        self.assertEqual(vec.byte_size, 0x60)
        self.assertEqual(m.chroot_dir_entry().option_type, 9)
