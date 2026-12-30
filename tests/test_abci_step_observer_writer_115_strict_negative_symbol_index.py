import importlib.util, os, pathlib, unittest
TOOL = "abci_step_observer_writer_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
from pathlib import Path as _P
_TEXT = [(0x1000, b'')]
_SECTIONS = [[]]
def _stub(name, **attrs):
    mod = types.ModuleType(name)
    for k, v in attrs.items(): setattr(mod, k, v)
    sys.modules[name] = mod
_stub('artifacts', ROOT=_P('/tmp'), check=lambda *a, **k: None,
      manifest_item=lambda *a, **k: {'sha256': ''})
_stub('fde_extents', fde_extents=lambda *a, **k: (None, [], None))
_stub('freeze_snapshot_115', SHA256='x', direct_calls=lambda *a, **k: [],
      fixed=lambda *a, **k: None, read_va=lambda d, va, s: b'',
      relative_relocations=lambda d: {}, rip_target=lambda *a, **k: 0,
      text=lambda d: _TEXT[0], frame=lambda *a, **k: (0, 0))
_stub('elf_index', sections=lambda d: _SECTIONS[0])
import struct
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def _data(self):
        data = bytearray(96)
        struct.pack_into('<I', data, 24, 0)
        struct.pack_into('<I', data, 48, 0)
        data[72:79] = b'memcpy\x00'
        _SECTIONS[0] = [{'name': '.dynsym', 'offset': 48, 'size': 24},
                        {'name': '.dynstr', 'offset': 72, 'size': 16}]
        return bytes(data)
    def test_defect(self):
        with self.assertRaises(ValueError):
            m.dynamic_symbol_name(self._data(), -1)
    def test_control(self):
        self.assertEqual(m.dynamic_symbol_name(self._data(), 0), b'memcpy')

if __name__ == "__main__":
    unittest.main()
