import importlib, importlib.util, os, sys
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    tools = root/'tools' if (root/'tools').is_dir() else root/'green'/'tools'
    sys.path.insert(0, str(tools))
    override = os.environ.get('MODULE_PATH')
    if override:
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)

import unittest
m = load('foundation_millis')
class T(unittest.TestCase):
    def test_second_section_header_mid_rows_is_refused(self):
        out = ("Disassembly of section .text:\n\n1000: 90 nop\n"
               "Disassembly of section .evil:\n1001: 90 nop\n")
        with self.assertRaises(ValueError):
            m.decode_export(out, 0x1000, 0x1002, b'\x90\x90')
    def test_single_section_header_still_decodes(self):
        out = "Disassembly of section .text:\n\n1000: 90 nop\n1001: 90 nop\n"
        self.assertEqual(m.decode_export(out, 0x1000, 0x1002, b'\x90\x90'),
                         {0x1000: b'\x90', 0x1001: b'\x90'})
if __name__ == '__main__': unittest.main()
