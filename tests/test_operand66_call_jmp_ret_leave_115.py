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
import x86_115 as X
def row(code, va=0x1000):
    data=code+b"\x90"*16
    return X.decode(lambda a,n: data[:n], va)
def machine():
    m=X.Machine(None); m.regs[X.RSP]=X.STACK_TOP-0x100; return m
class T(unittest.TestCase):
    def test_retw_pops_two_bytes(self):
        m=machine(); m.memory.write(m.regs[X.RSP],2,0x1234)
        self.assertEqual(m.step(row(b"\x66\xc3")),0x1234)
        self.assertEqual(m.regs[X.RSP],X.STACK_TOP-0x100+2)
        m=machine(); m.memory.write(m.regs[X.RSP],2,0x1234)
        self.assertEqual(m.step(row(b"\x66\xc2\x08\x00")),0x1234)
        self.assertEqual(m.regs[X.RSP],X.STACK_TOP-0x100+2+8)
    def test_jmp_r16_target_truncated(self):
        m=machine(); m.regs[0]=0xDEADBEEF00001234
        self.assertEqual(m.step(row(b"\x66\xff\xe0")),0x1234)
    def test_call_r16_pushes_two_bytes(self):
        m=machine(); m.regs[0]=0xDEADBEEF00001234; m.real=frozenset({0x1234})
        self.assertEqual(m.step(row(b"\x66\xff\xd0")),0x1234)
        self.assertEqual(m.regs[X.RSP],X.STACK_TOP-0x100-2)
        self.assertEqual(m.memory.read(m.regs[X.RSP],2),(0x1003)&0xFFFF)
    def test_leave16_pops_bp(self):
        m=machine(); m.regs[X.RBP]=X.STACK_TOP-0x80
        m.memory.write(X.STACK_TOP-0x80,2,0x5678)
        m.regs[X.RBP]=X.STACK_TOP-0x80
        m.step(row(b"\x66\xc9"))
        self.assertEqual(m.regs[X.RSP],X.STACK_TOP-0x80+2)
        self.assertEqual(m.regs[X.RBP]&0xFFFF,0x5678)
    def test_plain_forms_unchanged(self):
        m=machine(); m.memory.write(m.regs[X.RSP],8,0x1122334455667788)
        self.assertEqual(m.step(row(b"\xc3")),0x1122334455667788)
        self.assertEqual(m.regs[X.RSP],X.STACK_TOP-0x100+8)
        m=machine(); m.regs[0]=0x1122334455667788
        self.assertEqual(m.step(row(b"\xff\xe0")),0x1122334455667788)
        # REX.W wins over 66.
        m=machine(); m.regs[0]=0x1122334455667788
        self.assertEqual(m.step(row(b"\x66\x48\xff\xe0")),0x1122334455667788)
if __name__=="__main__": unittest.main()
