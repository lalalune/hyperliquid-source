import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "reproduce"):
    _m = types.ModuleType(_n)
    _m.sections = lambda *a: []
    _m.unwind_index = lambda *a: []
    _m.eh_frame_records = lambda *a: []
    _m.uleb = lambda *a: (0, 0)
    _m.expected_unwind_count = lambda *a: 0
    _m.load_inventory = lambda *a: None
    sys.modules.setdefault(_n, _m)
import risk_outcome_enum_entry_115 as mod  # noqa: E402
class Img:
    def __init__(self, raw):
        self.raw, self.cache = raw, {}
    def read(self, va, n):
        return (self.raw + b"\x90" * 16)[:n]
def dec(code):
    return mod.decode(Img(bytes.fromhex(code)), 0x1000)
class T(unittest.TestCase):
    def test_prefix_sequences_decode(self):
        for code, op, ln in (("3c05", "cmp", 2), ("2e3c05", "cmp", 3),
                             ("48663c05", "cmp", 4), ("2e84c0", "test", 3),
                             ("6784c0", "test", 3), ("2efec0", "inc", 3),
                             ("2e0f0b", "ud2", 3)):
            ins = dec(code)
            self.assertEqual((ins.op, ins.length), (op, ln), code)
    def test_fault_forms_refused(self):
        for code in ("66" * 14 + "3c05", "678403", "f08403"):
            with self.assertRaises(Exception, msg=code):
                dec(code)
if __name__ == "__main__":
    unittest.main()
