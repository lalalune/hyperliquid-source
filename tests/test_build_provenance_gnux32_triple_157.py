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
m = load('build_provenance')
def elf(payload):
    header = bytearray(64)
    header[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<HH', header, 16, 3, 0x3E)
    shstr = b'\0'; shoff = 64 + len(payload) + len(shstr)
    struct.pack_into('<Q', header, 40, shoff)
    struct.pack_into('<HHH', header, 58, 64, 1, 0)
    section = struct.pack('<IIQQQQIIQQ', 0, 3, 0, 0,
                          64 + len(payload), len(shstr), 0, 0, 1, 0)
    return bytes(header) + payload + shstr + section
def triples(payload):
    return [i['value'] for i in m.derive(elf(payload))
            if i['key'] == 'string.target_triple']
class T(unittest.TestCase):
    def test_gnux32_is_not_the_gnu_triple(self):
        self.assertEqual(
            triples(b'\0x86_64-unknown-linux-gnux32\0'), [])
    def test_gnu_triple_still_recorded(self):
        self.assertEqual(
            triples(b'\0x86_64-unknown-linux-gnu\0'),
            ['x86_64-unknown-linux-gnu'])
if __name__ == '__main__': unittest.main()
