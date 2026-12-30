import importlib.util, struct, sys, types, unittest
from pathlib import Path
_tools = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(_tools))
try:
    import artifacts, elf_index, fde_extents  # noqa: F401
except ImportError:
    sys.modules.setdefault("artifacts", types.ModuleType("artifacts"))
    sys.modules.setdefault("elf_index", types.ModuleType("elf_index"))
    sys.modules.setdefault("fde_extents", types.ModuleType("fde_extents"))
    sys.modules["artifacts"].ROOT = Path(".")
    sys.modules["elf_index"].sections = lambda data: []
    sys.modules["fde_extents"].fde_extents = lambda data: (None, [], None)
    sys.modules["fde_extents"].eh_frame_records = lambda data, secs: (None, [])
    pass
_p = _tools / "block_fill_writers_static.py"
_s = importlib.util.spec_from_file_location("block_fill_writers_static", _p)
m = importlib.util.module_from_spec(_s); _s.loader.exec_module(m)

def sec(name, typ, addr=0x1000, off=0x100, size=0x100, flags=6):
    return {"name": name, "type": typ, "address": addr, "offset": off,
            "size": size, "flags": flags}
DATA = bytes(i % 251 for i in range(0x2000))
SECS = []
m.sections = lambda data: list(SECS)

def with_text(body):
    SECS[:] = [sec(".text", 1, size=len(body))]
    return DATA[:0x100] + body + DATA[0x100 + len(body):]
class T(unittest.TestCase):
    def test_null_does_not_shadow_text(self):
        SECS[:] = [sec("", 0, off=0x900), sec(".text", 1)]
        self.assertEqual(m.read(0x1000, DATA, 16), (0x100, DATA[0x100:0x110]))
        SECS[:] = [sec("", 0, off=0x900)]
        with self.assertRaises(ValueError): m.read(0x1000, DATA, 16)
    def test_overrun_beyond_section_refused(self):
        SECS[:] = [sec(".text", 1, size=0x10)]
        with self.assertRaises(ValueError): m.read(0x1000, DATA, 0x20)
        with self.assertRaises(ValueError): m.read(0x1008, DATA, 0x10)
    def test_truncated_file_not_short_read(self):
        SECS[:] = [sec(".text", 1, off=0x1f8)]
        with self.assertRaises(ValueError): m.read(0x1000, DATA[:0x200], 16)
    def test_rip_final_lea_and_ff_found(self):
        body = b"\x90" * 3 + b"\x48\x8d\x3d" + struct.pack("<i", 0x100)
        self.assertEqual(m.rip_references(with_text(body), 0x1000 + 3 + 7 + 0x100), [0x1003])
        body = b"\x90" * 2 + b"\xff\x15" + struct.pack("<i", 0x100)
        self.assertEqual(m.rip_references(with_text(body), 0x1000 + 2 + 6 + 0x100), [0x1002])
    def test_rip_truncated_c7_at_tail_ignored(self):
        body = b"\x48\xc7\x05" + struct.pack("<i", 0) + b"\x00"
        self.assertEqual(m.rip_references(with_text(body), 0x1000 + 11), [])
    def test_control_nobits_and_plain_read(self):
        SECS[:] = [sec(".bss", 8, off=0x900, flags=3), sec(".text", 1)]
        self.assertEqual(m.read(0x1010, DATA, 4), (0x110, DATA[0x110:0x114]))
        self.assertEqual(m.read(0x10f0, DATA)[1], DATA[0x1f0:0x200])
if __name__ == "__main__":
    unittest.main()
