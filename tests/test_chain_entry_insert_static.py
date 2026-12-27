import importlib.util, struct, sys, types, unittest
from pathlib import Path
_tools = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(_tools))
try:
    import artifacts, elf_index, fde_extents, foundation_millis  # noqa: F401
except ImportError:
    sys.modules.setdefault("artifacts", types.ModuleType("artifacts"))
    sys.modules.setdefault("elf_index", types.ModuleType("elf_index"))
    sys.modules.setdefault("fde_extents", types.ModuleType("fde_extents"))
    sys.modules.setdefault("foundation_millis", types.ModuleType("foundation_millis"))
    sys.modules["artifacts"].ROOT = Path(".")
    sys.modules["elf_index"].sections = lambda data: []
    sys.modules["fde_extents"].fde_extents = lambda data: (None, [], None)
    sys.modules["fde_extents"].eh_frame_records = lambda data, secs: (None, [])
    sys.modules["foundation_millis"].decode_export = lambda *a: {}
    sys.modules["foundation_millis"].require = lambda c, msg: (_ for _ in ()).throw(ValueError(msg)) if not c else None
    pass
_p = _tools / "chain_entry_insert_static.py"
_s = importlib.util.spec_from_file_location("chain_entry_insert_static", _p)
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
        self.assertEqual(m.read(DATA, 0x1000, 16), DATA[0x100:0x110])
        SECS[:] = [sec("", 0, off=0x900)]
        with self.assertRaises(ValueError): m.read(DATA, 0x1000, 16)
    def test_truncated_file_not_short_read(self):
        SECS[:] = [sec(".text", 1, off=0x1f8)]
        with self.assertRaises(ValueError): m.read(DATA[:0x200], 0x1000, 16)
    def test_rela_partial_and_null_shadow(self):
        entry = struct.pack("<QQq", 0x5000, 8, 0x1234)
        data = DATA[:0x100] + entry + b"\x00" + DATA[0x119:]
        SECS[:] = [sec(".rela.dyn", 7, addr=0, size=25)]
        with self.assertRaises(ValueError): m.relocations(data)
        SECS[:] = [sec(".rela.dyn", 0, addr=0, off=0x900, size=0),
                   sec(".rela.dyn", 7, addr=0, size=24)]
        self.assertEqual(m.relocations(data)[0]["addend"], 0x1234)
    def test_dynsym_name_bounds(self):
        data = bytearray(DATA)
        struct.pack_into("<I", data, 0x100 - 24, 1)   # entry before .dynsym
        struct.pack_into("<I", data, 0x100, 1)
        data[0x200:0x208] = b"\x00abc\x00\x00\x00\x00"
        data[0x200 + 100:0x200 + 105] = b"evil\x00"
        SECS[:] = [sec(".dynsym", 11, addr=0, size=24),
                   sec(".dynstr", 3, addr=0, off=0x200, size=8)]
        self.assertEqual(m.dynsym_name(bytes(data), 0), "abc")
        with self.assertRaises(ValueError): m.dynsym_name(bytes(data), -1)
        struct.pack_into("<I", data, 0x100, 100)
        with self.assertRaises(ValueError): m.dynsym_name(bytes(data), 0)
        struct.pack_into("<I", data, 0x100, 1)
        SECS[1] = sec(".dynstr", 3, addr=0, off=0x200, size=4)
        data[0x204:0x208] = b"def\x00"
        with self.assertRaises(ValueError): m.dynsym_name(bytes(data), 0)
    def test_census_tail(self):
        self.assertEqual(m.body_call_census(b"\xe8\x00", 0x1000, [0x2000]), {0x2000: []})
        self.assertEqual(m.body_slot_census(b"\xff\x15\x00", 0x1000, [0x2000]), {0x2000: []})
        body = b"\x90" * 3 + b"\x48\x8d\x3d" + struct.pack("<i", 0x100)
        self.assertEqual(m.body_lea_targets(body, 0x1000), [(0x1003, 0x1003 + 7 + 0x100), (0x1004, 0x1004 + 6 + 0x100)])
        SECS[:] = [sec(".text", 1, size=3)]
        data = DATA[:0x100] + b"\xff\x15\x00" + DATA[0x103:]
        self.assertEqual(m.slot_census(data, 0x2000, lambda va: None), [])
    def test_control_nobits_and_plain_read(self):
        SECS[:] = [sec(".bss", 8, off=0x900, flags=3), sec(".text", 1)]
        self.assertEqual(m.read(DATA, 0x1010, 4), DATA[0x110:0x114])
if __name__ == "__main__":
    unittest.main()
