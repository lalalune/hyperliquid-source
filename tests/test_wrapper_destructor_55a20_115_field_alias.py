import importlib.util
import pathlib
import unittest


def _load():
    path = (pathlib.Path(__file__).resolve().parents[1] / "tools"
            / "wrapper_destructor_55a20_115.py")
    spec = importlib.util.spec_from_file_location(
        "wrapper_destructor_55a20_115", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class WrapperFieldAliasTest(unittest.TestCase):
    def test_same_pointer_both_fields_refuses(self):
        m = _load()
        for field_48, field_38 in [(0x1000, 0x1000),
                                   (0x1000, (1 << 64) + 0x1000),
                                   ("tok", "tok")]:
            wrapper = m.Wrapper(m.Subobject(
                m.DERIVED_DESTRUCTOR, field_48, field_38))
            with self.subTest(fields=(field_48, field_38)):
                with self.assertRaises(ValueError):
                    m.destroy(wrapper, lambda w: None)
                self.assertEqual(wrapper.released, [])
                self.assertIsNone(wrapper.sub.vptr)

    def test_distinct_fields_control(self):
        m = _load()
        wrapper = m.Wrapper(m.Subobject(
            m.DERIVED_DESTRUCTOR, 0x1000, 0x2000))
        self.assertEqual(m.destroy(wrapper, lambda w: None),
                         "inlined")
        self.assertEqual(wrapper.released, [0x1000, 0x2000])
        wrapper = m.Wrapper(m.Subobject(
            m.DERIVED_DESTRUCTOR, 0x1000, None))
        self.assertEqual(m.destroy(wrapper, lambda w: None),
                         "inlined")
        self.assertEqual(wrapper.released, [0x1000])


if __name__ == "__main__":
    unittest.main()
