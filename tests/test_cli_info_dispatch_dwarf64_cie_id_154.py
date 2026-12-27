import importlib, importlib.util, os, struct, sys, unittest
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
m = load('cli_info_dispatch')
CIE_BODY = bytes([1, 0, 1, 0x7c, 16])  # v1, no augmentation, align 1/-4, reg 16
def section(data):
    return {'offset': 0, 'addr': 0x1000, 'size': len(data)}
class T(unittest.TestCase):
    def test_dwarf64_cie_and_fde_parse(self):
        # DWARF64: 0xffffffff + u64 length, then an 8-byte CIE_id
        # (all ones for the CIE, the CIE offset for the FDE).
        cie = struct.pack('<IQ', 0xffffffff, 8 + len(CIE_BODY)) \
            + struct.pack('<Q', (1 << 64) - 1) + CIE_BODY
        fde_field = len(cie) + 12
        fde = struct.pack('<IQ', 0xffffffff, 24) \
            + struct.pack('<QQQ', fde_field, 0x2000, 0x40)
        data = cie + fde + struct.pack('<I', 0)
        self.assertEqual(m.parse_fdes(data, section(data)), [(0x2000, 0x2040)])
    def test_dwarf32_cie_and_fde_still_parse(self):
        cie = struct.pack('<II', 4 + len(CIE_BODY), 0) + CIE_BODY
        fde_field = len(cie) + 4
        fde = struct.pack('<IIQQ', 20, fde_field, 0x2000, 0x40)
        data = cie + fde + struct.pack('<I', 0)
        self.assertEqual(m.parse_fdes(data, section(data)), [(0x2000, 0x2040)])
if __name__ == '__main__': unittest.main()
