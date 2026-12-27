import importlib.util, struct, sys, types, unittest
from pathlib import Path
_tools = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(_tools))
try:
    import elf_index, fde_extents  # noqa: F401
except ImportError:
    sys.modules.setdefault("elf_index", types.ModuleType("elf_index"))
    sys.modules.setdefault("fde_extents", types.ModuleType("fde_extents"))
    sys.modules["elf_index"].sections = lambda data: []
    sys.modules["fde_extents"].fde_extents = lambda data: (None, [], None)
    sys.modules["fde_extents"].eh_frame_records = lambda data, secs: (None, [])
    pass
_p = _tools / "evm_block_header_vec_115.py"
_s = importlib.util.spec_from_file_location("evm_block_header_vec_115", _p)
m = importlib.util.module_from_spec(_s); _s.loader.exec_module(m)

def sec(name, typ, addr=0x1000, off=0x100, size=0x100, flags=6):
    return {"name": name, "type": typ, "address": addr, "offset": off,
            "size": size, "flags": flags}
DATA = bytes(i % 251 for i in range(0x2000))
def make(secs, data=DATA):
    old = m.elf_index.sections
    m.elf_index.sections = lambda d: list(secs)
    try:
        return m.Image(data, check=False)
    finally:
        m.elf_index.sections = old
BASE = [sec(".text", 1), sec(".rela.dyn", 7, addr=0, off=0x100, size=0)]
class T(unittest.TestCase):
    def test_null_does_not_shadow_text(self):
        img = make([sec("", 0, off=0x900)] + BASE)
        self.assertEqual(img.read(0x1000, 16), DATA[0x100:0x110])
        self.assertEqual(img.section_of(0x1000)[0], ".text")
    def test_read_overrun_beyond_section(self):
        img = make(BASE)
        with self.assertRaises(m.ToolError): img.read(0x10f8, 16)
        with self.assertRaises(m.ToolError): img.word(0x10fc)
    def test_truncated_file_not_short_read(self):
        img = make(BASE, DATA[:0x108])
        with self.assertRaises(m.ToolError): img.read(0x1000, 16)
        with self.assertRaises(m.ToolError): img.code(0x1000, 16)
    def test_rela_partial_and_null_shadow(self):
        with self.assertRaises(m.ToolError):
            make([sec(".text", 1), sec(".rela.dyn", 7, addr=0, off=0x300, size=25)])
        entry = struct.pack("<QQq", 0x5000, 8, 0x1234)
        data = DATA[:0x900] + entry + DATA[0x918:]
        img = make([sec(".rela.dyn", 0, addr=0, off=0x900, size=24)] + BASE, data)
        self.assertEqual(img.relative, {})
        img = make([sec(".text", 0, addr=0x2000, off=0x900)] + BASE)
        self.assertEqual(img.code(0x1000, 4), DATA[0x100:0x104])
    def test_control_nobits_and_plain_read(self):
        img = make(BASE + [sec(".bss", 8, addr=0x3000, off=0x900, flags=3)])
        self.assertEqual(img.read(0x1010, 4), DATA[0x110:0x114])
        self.assertEqual(img.code(0x1000, 4), DATA[0x100:0x104])
        with self.assertRaises(m.ToolError): img.read(0x3000, 4)
if __name__ == "__main__":
    unittest.main()
