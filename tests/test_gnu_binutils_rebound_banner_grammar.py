import importlib.util, os, pathlib, unittest
TOOL = "gnu_binutils"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        import re
        m._VERSION = '.*'
        m._TOOL_NAME = re.compile(r'.*')
        self.assertIsNone(m.validated_banner('objdump', 'GNU objdump evil'))
    def test_control(self):
        self.assertEqual(m.validated_banner('objdump', 'GNU objdump (GNU Binutils) 2.44'),
                         'GNU objdump (GNU Binutils) 2.44')

if __name__ == "__main__":
    unittest.main()
