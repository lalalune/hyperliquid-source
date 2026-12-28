import importlib.util, os, pathlib, unittest
TOOL = "cfoptions_groups_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_same_group_object_counted_twice(self):
        vec = m.build_cfoptions_configurable()
        vec.groups.append(vec.groups[0])
        with self.assertRaises(ValueError):
            vec.size
    def test_control(self):
        vec = m.build_cfoptions_configurable()
        self.assertEqual(vec.size, 2)
        self.assertEqual(vec.capacity, 2)
        self.assertEqual([g.name for g in vec.groups],
                         ["MutableCFOptions", "ImmutableCFOptions"])
        self.assertEqual(vec.byte_size, 2 * m.ELEMENT_SIZE)
if __name__ == "__main__": unittest.main()
