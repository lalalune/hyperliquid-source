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

import struct, unittest
m = load('elf_index')
def elf(text_type):
    names = b'\0.text\0.shstrtab\0'
    text_off, names_off, shoff = 64, 80, 80 + len(names)
    data = bytearray(shoff + 3*64)
    data[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<Q', data, 24, 0x1000)          # e_entry
    struct.pack_into('<Q', data, 40, shoff)           # e_shoff
    struct.pack_into('<HHH', data, 58, 64, 3, 2)      # entsize, count, names
    data[names_off:names_off+len(names)] = names
    # .text: name 1, type, alloc|exec, addr, offset, size
    struct.pack_into('<IIQQQQIIQQ', data, shoff+64, 1, text_type, 0x6, 0x1000, text_off, 16, 0, 0, 1, 0)
    struct.pack_into('<IIQQQQIIQQ', data, shoff+128, 7, 3, 0, 0, names_off, len(names), 0, 0, 1, 0)
    return bytes(data)
class T(unittest.TestCase):
    def test_entry_in_note_section_has_no_code_mapping(self):
        with self.assertRaises(ValueError):
            m.entry_file_offset(elf(7))  # SHT_NOTE, alloc|exec
    def test_entry_in_progbits_still_maps(self):
        self.assertEqual(m.entry_file_offset(elf(1)), 64)
if __name__ == '__main__': unittest.main()
