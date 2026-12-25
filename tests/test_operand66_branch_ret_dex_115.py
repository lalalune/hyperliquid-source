import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "hip3_subrecord_helpers_115"):
    sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
_eng = sys.modules["hip3_subrecord_helpers_115"]
_eng.TARGET = 0; _eng.SHA115 = "0" * 64
class _Reject(Exception): pass
_eng.Reject = _Reject
_eng.Image = object
_eng.sx = lambda v, bits: v - (1 << bits) if v >> (bits - 1) & 1 else v
import importlib
MODS=[importlib.import_module(n) for n in ['dex_registry_stage_writers_115', 'dex_registry_sub_deployers_115']]

class Img:
    def __init__(self, code): self._c=code+b"\x90"*16; self.cache={}
    def read(self, va, n): return self._c[:n]
def dec(m, code):
    img = Img(code)
    img.__class__ = type("Img", (m.Image,), {"read": Img.read})
    return m.decode(img, 0x1000)
class T(unittest.TestCase):
    def test_66_indirect_call_jmp_and_ret_rejected(self):
        for m in MODS:
            for code in (b"\x66\xff\x15\x00\x00\x00\x00",
                         b"\x66\xff\x25\x00\x00\x00\x00", b"\x66\xc3"):
                with self.assertRaises(m.Reject, msg=(m.__name__, code.hex())):
                    dec(m, code)
    def test_plain_and_rexw_forms_unchanged(self):
        for m in MODS:
            self.assertEqual(dec(m, b"\xff\x15\x00\x00\x00\x00").mn, "call_mem")
            self.assertEqual(dec(m, b"\xff\x25\x00\x00\x00\x00").mn, "jmp_mem")
            self.assertEqual(dec(m, b"\xc3").mn, "ret")
            self.assertEqual(dec(m, b"\x66\x48\xc3").mn, "ret")
if __name__=="__main__": unittest.main()
