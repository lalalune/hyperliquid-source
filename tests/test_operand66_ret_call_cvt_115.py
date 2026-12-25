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
import fees_credit_distribution_115 as fees
import open_order_threshold_115 as oo
def dec(m, code): return m.decode_one(code+b"\x90"*16, 0, 0x1000)
class T(unittest.TestCase):
    def test_66_ret_and_indirect_call_rejected(self):
        for m in (fees, oo):
            for code in (b"\x66\xc3", b"\x66\xff\xd0"):
                with self.assertRaises(m.EvidenceError, msg=(m.__name__, code.hex())):
                    dec(m, code)
        with self.assertRaises(oo.EvidenceError):
            dec(oo, b"\x66\xff\xe0")
    def test_plain_and_rexw_unchanged(self):
        for m in (fees, oo):
            self.assertEqual(dec(m, b"\xc3").op, "ret")
            self.assertEqual(dec(m, b"\xff\xd0").op, "call")
            self.assertEqual(dec(m, b"\x66\x48\xc3").op, "ret")
    def test_open_order_cvt66_not_word(self):
        # 66 before F2 does not shrink CVTSI2SD/CVTTSD2SI to 16 bits.
        ins=dec(oo, b"\x66\xf2\x0f\x2a\xc0")
        self.assertEqual((ins.op, ins.width, ins.ops[1][2]), ("cvtsi2sd", 32, 32))
        ins=dec(oo, b"\x66\xf2\x0f\x2c\xc0")
        self.assertEqual((ins.op, ins.width, ins.ops[0][2]), ("cvttsd2si", 32, 32))
if __name__=="__main__": unittest.main()
