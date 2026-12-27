import importlib.util,sys,types,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
class _Dyn(types.ModuleType):
 __path__=[]
 def __getattr__(self,k): return type(k,(),{})
for _n in ['elf_index','fde_extents']:
 try: _f=importlib.util.find_spec(_n)
 except ModuleNotFoundError: _f=None
 if _f is None:
  _m=_Dyn(_n); _m.sections=lambda data:[]; _m.eh_frame_records=lambda data,secs=None:([],[]); _m.uleb=lambda *a,**k:(0,0); sys.modules[_n]=_m
import node_runtime_env_collect as t
class ShiftFlagTests(unittest.TestCase):
    def run_shift(self, sub, imm, bits, value, cf=False, of=False, zf=False):
        cell = [value]
        cpu = type('Cpu', (), {})()
        cpu.cf, cpu.of, cpu.zf = cf, of, zf
        cpu.sf = cpu.pf = False
        opnd = (lambda c, b: cell[0] & ((1 << b) - 1),
                lambda c, v, b: cell.__setitem__(0, v), None)
        t.shift_fn(sub, opnd, imm, bits)(cpu)
        return cell[0], cpu

    def test_shl_count1_sets_cf_and_of(self):
        # shl ecx, 1 with ecx = 0x80000000: result 0, CF = 1, OF = 1.
        result, cpu = self.run_shift(4, 1, 32, 0x80000000)
        self.assertEqual(result, 0)
        self.assertTrue(cpu.cf)
        self.assertTrue(cpu.of)
        self.assertTrue(cpu.zf)

    def test_shr_count1_sets_cf_and_of(self):
        # shr ecx, 1 with ecx = 0x80000001: CF = 1, OF = MSB(original) = 1.
        result, cpu = self.run_shift(5, 1, 32, 0x80000001)
        self.assertEqual(result, 0x40000000)
        self.assertTrue(cpu.cf)
        self.assertTrue(cpu.of)

    def test_count_is_masked(self):
        # shl ecx, 33 masks the count to 1.
        result, cpu = self.run_shift(4, 33, 32, 1)
        self.assertEqual(result, 2)
        self.assertFalse(cpu.cf)

    def test_masked_zero_count_preserves_flags(self):
        # shl ecx, 32 masks to 0: no flag changes.
        result, cpu = self.run_shift(4, 32, 32, 0, cf=True, of=True, zf=False)
        self.assertEqual(result, 0)
        self.assertTrue(cpu.cf)
        self.assertTrue(cpu.of)
        self.assertFalse(cpu.zf)


if __name__=='__main__': unittest.main()
