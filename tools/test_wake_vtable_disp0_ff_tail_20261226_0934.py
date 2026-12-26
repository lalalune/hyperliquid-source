import sys, types
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))

import unittest
import wake_vtable_callmut_static as w
class T(unittest.TestCase):
    def test_disp0_inventory(self):
        rows=[(0x1010,'call *(%rax)',''),(0x1020,'call *0x28(%rax)',''),(0x1030,'jmp *(%rcx)','')]
        w._raw_candidate_bodies=lambda elf:set()
        w.BODY_ANCHORS={'b':0x1000}
        w._objdump_range=lambda p,s,e:rows
        class Elf:
            fdes=[]
            def body_of(self,a): return (0x1000,0x1100)
        _,_,inv=w._decode_layer(Elf(),'x')
        self.assertEqual(inv['b']['disp'],{'0x0':['0x1010','0x1030'],'0x28':['0x1020']})
    def test_ff_tail(self):
        class Elf:
            def __init__(s,t): s.t=t
            def text(s): return (0x1000,s.t)
        self.assertEqual(w._raw_ff_census(Elf(b'\x90'*8+b'\xff\x50\x28'))['disp_0x28'],1)
        self.assertEqual(w._raw_ff_census(Elf(b'\xff\x50\x28'+b'\x90'*8))['disp_0x28'],1)
if __name__=='__main__': unittest.main()
