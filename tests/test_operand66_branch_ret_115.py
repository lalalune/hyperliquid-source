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
MODS=[importlib.import_module(n) for n in ['re006_tif_codec_115', 're007_borrow_lend_codec_115', 're009_indexed_artifact_content_115', 're015_abstraction_kind_codec_115', 'risk_outcome_kind_codec_115']]

class Img:
    def __init__(self, code): self._c=code+b"\x90"*16; self.cache={}
    def read(self, va, n): return self._c[:n]
def dec(m, code):
    img = Img(code)
    if hasattr(m, "Image"):
        img.__class__ = type("Img", (m.Image,), {"read": Img.read})
    return m.decode(img, 0x1000)
class T(unittest.TestCase):
    def test_66_indirect_call_jmp_and_ret_rejected(self):
        # 66 FF /2, 66 FF /4 are CALL/JMP r/m16 and 66 C3 is RETW
        # (2-byte return slot); these decoders only model the r/m64
        # forms (size=8 target, 8-byte ret pop), so the 66 forms
        # must fail closed instead of executing as 64-bit.
        for m in MODS:
            for code in (b"\x66\xff\x15\x00\x00\x00\x00", b"\x66\xff\xe0", b"\x66\xc3"):
                with self.assertRaises(m.Reject, msg=(m.__name__, code.hex())):
                    dec(m, code)
    def test_plain_and_rexw_forms_unchanged(self):
        for m in MODS:
            self.assertEqual(dec(m, b"\xff\xe0").op, "jmpind")
            self.assertEqual(dec(m, b"\xc3").op, "ret")
            # REX.W wins over 66: still the 64-bit forms.
            self.assertEqual(dec(m, b"\x66\x48\xff\xe0").op, "jmpind")
            self.assertEqual(dec(m, b"\x66\x48\xc3").op, "ret")
if __name__=="__main__": unittest.main()
