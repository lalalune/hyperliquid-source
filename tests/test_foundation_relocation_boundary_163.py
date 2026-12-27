import importlib, importlib.util, os, sys
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    override = os.environ.get('MODULE_PATH')
    if override:
        sys.path.insert(0, str(Path(override).parent))
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    sys.path.insert(0, str(root/'tools'))
    return importlib.import_module(name)
import unittest

m=load('foundation_millis')
class T(unittest.TestCase):
    def test_relocation_inside_instruction_is_refused(self):
        out=" 0: aa bb  nop\n 1: R_X86_64_PC32 foo\n"
        with self.assertRaises(ValueError): m.decode_export(out,0,2,b'\xaa\xbb')
    def test_relocation_at_boundary_still_attests(self):
        out=" 0: aa bb  nop\n 0: R_X86_64_PC32 foo\n"
        self.assertEqual(m.decode_export(out,0,2,b'\xaa\xbb'),{0:b'\xaa\xbb'})

if __name__=='__main__': unittest.main()
