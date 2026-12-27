import importlib.util, struct, sys, types, unittest
from pathlib import Path
_tools = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(_tools))
try:
    import elf_index, fde_extents, foundation_millis  # noqa: F401
except ImportError:
    sys.modules.setdefault("elf_index", types.ModuleType("elf_index"))
    sys.modules.setdefault("fde_extents", types.ModuleType("fde_extents"))
    sys.modules.setdefault("foundation_millis", types.ModuleType("foundation_millis"))
    sys.modules["elf_index"].sections = lambda data: []
    sys.modules["fde_extents"].fde_extents = lambda data: (None, [], None)
    sys.modules["fde_extents"].eh_frame_records = lambda data, secs: (None, [])
    sys.modules["foundation_millis"].decode_export = lambda *a: {}
    sys.modules["foundation_millis"].require = lambda c, msg: (_ for _ in ()).throw(ValueError(msg)) if not c else None
    pass
_p = _tools / "assembled_record_readers_static.py"
_s = importlib.util.spec_from_file_location("assembled_record_readers_static", _p)
m = importlib.util.module_from_spec(_s); _s.loader.exec_module(m)

def sec(name, typ, addr=0x1000, off=0x100, size=0x100, flags=6):
    return {"name": name, "type": typ, "address": addr, "offset": off,
            "size": size, "flags": flags}
DATA = bytes(i % 251 for i in range(0x2000))
SECS = []
m.sections = lambda data: list(SECS)

class T(unittest.TestCase):
    def test_null_does_not_shadow_text(self):
        SECS[:] = [sec("", 0, off=0x900), sec(".text", 1)]
        self.assertEqual(m.read(DATA, 0x1000, 16), (0x100, DATA[0x100:0x110]))
    def test_null_only_not_file_backed(self):
        SECS[:] = [sec("", 0, off=0x900)]
        with self.assertRaises(ValueError): m.read(DATA, 0x1000, 16)
    def test_short_first_section_does_not_block_full_span(self):
        SECS[:] = [sec(".a", 1, size=8), sec(".text", 1, off=0x200)]
        self.assertEqual(m.read(DATA, 0x1000, 16), (0x200, DATA[0x200:0x210]))
    def test_truncated_file_not_short_read(self):
        SECS[:] = [sec(".text", 1, off=0x1f8)]
        with self.assertRaises(ValueError): m.read(DATA[:0x200], 0x1000, 16)
    def test_rela_partial_and_null_shadow(self):
        entry = struct.pack("<QQq", 0x5000, 8, 0x1234)
        data = DATA[:0x100] + entry + b"\x00" + DATA[0x119:]
        SECS[:] = [sec(".rela.dyn", 7, addr=0, size=25)]
        with self.assertRaises(ValueError): m._relocations(data)
        SECS[:] = [sec(".rela.dyn", 0, addr=0, off=0x900, size=0),
                   sec(".rela.dyn", 7, addr=0, size=24)]
        self.assertEqual(m._relocations(data)[0x5000]["addend"], 0x1234)
    def test_control_nobits_and_plain_read(self):
        SECS[:] = [sec(".bss", 8, off=0x900, flags=3), sec(".text", 1)]
        self.assertEqual(m.read(DATA, 0x1010, 4), (0x110, DATA[0x110:0x114]))
if __name__ == "__main__":
    unittest.main()
