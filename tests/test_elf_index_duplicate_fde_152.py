import struct, sys, types, unittest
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
sys.modules.setdefault('reproduce', types.SimpleNamespace(load_inventory=lambda p: {}))
e = load('elf_index')
def build(fdes):
    names = b'\0.text\0.eh_frame_hdr\0.eh_frame\0.shstrtab\0'
    def noff(n): return names.index(('\0'+n+'\0').encode())+1
    data = bytearray(0x500 + 5 * 64)
    data[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<Q', data, 40, 0x500)          # e_shoff
    struct.pack_into('<HHH', data, 58, 64, 5, 4)     # entsize, count, names
    hdr_addr, frame_addr, text_addr = 0x2000, 0x2100, 0x1000
    data[0x200:0x204] = bytes([1, 0x1b, 0x03, 0x3b])
    struct.pack_into('<iI', data, 0x204, frame_addr - (hdr_addr + 4), len(fdes))
    for i, fde in enumerate(fdes):
        struct.pack_into('<ii', data, 0x20c + i * 8,
                         (text_addr + i * 0x10) - hdr_addr, fde - hdr_addr)
    data[0x400:0x400 + len(names)] = names
    secs = [('', 0, 0, 0, 0, 0),
            ('.text', 1, 0x6, text_addr, 0x100, 0x100),
            ('.eh_frame_hdr', 1, 0x2, hdr_addr, 0x200, 12 + 8 * len(fdes)),
            ('.eh_frame', 1, 0x2, frame_addr, 0x300, 0x100),
            ('.shstrtab', 3, 0, 0, 0x400, len(names))]
    for i, (name, typ, flags, addr, off, size) in enumerate(secs):
        struct.pack_into('<IIQQQQIIQQ', data, 0x500 + i * 64,
                         noff(name) if name else 0, typ, flags, addr, off, size, 0, 0, 1, 0)
    return bytes(data)
class T(unittest.TestCase):
    def test_two_starts_sharing_one_fde_rejected(self):
        with self.assertRaises(ValueError):
            e.unwind_index(build([0x2110, 0x2110]))
    def test_distinct_fdes_accepted(self):
        _, entries = e.unwind_index(build([0x2110, 0x2120]))
        self.assertEqual(len(entries), 2)
if __name__ == '__main__': unittest.main()
