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

import os, struct, tempfile, unittest
m = load('fde_extents')
def elf():
    names = b'\0.text\0.eh_frame_hdr\0.eh_frame\0.shstrtab\0'
    text_addr, hdr_addr, frame_addr = 0x1000, 0x2000, 0x2100
    # CIE: zR augmentation, code_align 1, data_align -8, reg 16, R=pcrel/sdata4
    cie_body = b'\x01zR\0\x01\x78\x10\x01\x1b'
    cie = struct.pack('<II', 4+len(cie_body), 0) + cie_body
    fde_va = frame_addr + len(cie)
    begin = text_addr - (fde_va + 8)
    fde_body = struct.pack('<ii', begin, 16) + b'\0'
    fde = struct.pack('<II', 4+len(fde_body), len(cie)+4) + fde_body
    frame = cie + fde + struct.pack('<I', 0)
    hdr = bytes([1, 0x1b, 0x03, 0x3b]) + struct.pack(
        '<iIii', frame_addr-(hdr_addr+4), 1, text_addr-hdr_addr, fde_va-hdr_addr)
    text_off, hdr_off, frame_off = 64, 80, 100
    names_off = frame_off + len(frame)
    shoff = names_off + len(names)
    data = bytearray(shoff + 5*64)
    data[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<Q', data, 40, shoff)
    struct.pack_into('<HHH', data, 58, 64, 5, 4)
    data[hdr_off:hdr_off+len(hdr)] = hdr
    data[frame_off:frame_off+len(frame)] = frame
    data[names_off:names_off+len(names)] = names
    secs = [(1, 1, 0x6, text_addr, text_off, 16),
            (7, 1, 0x2, hdr_addr, hdr_off, len(hdr)),
            (21, 1, 0x2, frame_addr, frame_off, len(frame)),
            (31, 3, 0, 0, names_off, len(names))]
    for i, (name, typ, flags, addr, off, size) in enumerate(secs, 1):
        struct.pack_into('<IIQQQQIIQQ', data, shoff+i*64,
                         name, typ, flags, addr, off, size, 0, 0, 1, 0)
    return bytes(data)
class T(unittest.TestCase):
    def test_hardlinked_output_must_not_overwrite_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); binary = root/'node'; binary.write_bytes(elf())
            os.link(binary, root/'out.tsv')
            with self.assertRaisesRegex(ValueError, 'overwrite'):
                m.generate(binary, root/'out')
            self.assertEqual(binary.read_bytes(), elf())
    def test_distinct_outputs_still_generate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); binary = root/'node'; binary.write_bytes(elf())
            summary = m.generate(binary, root/'out')
            self.assertEqual(summary['fde_records'], 1)
if __name__ == '__main__': unittest.main()
