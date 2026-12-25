import pathlib,sys,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import x86_115
def window(raw):
    data=bytes(raw)+bytes(16)
    return lambda va,count: data[va:va+count]
class CbwTests(unittest.TestCase):
    def test_decode_66_98_is_cbw_not_cwde(self):
        row=x86_115.decode(window([0x66,0x98]),0)
        self.assertEqual((row.op,row.size,row.width),("cbw",2,2))
        self.assertEqual(x86_115.decode(window([0x98]),0).op,"cwde")
        self.assertEqual(x86_115.decode(window([0x48,0x98]),0).op,"cdqe")
    def test_cbw_sign_extends_al_into_ax_preserving_upper_rax(self):
        machine=x86_115.Machine(None)
        machine.regs[x86_115.RAX]=0x1122334455667780
        machine.step(x86_115.decode(window([0x66,0x98]),0))
        self.assertEqual(machine.regs[x86_115.RAX],0x112233445566FF80)
        machine.regs[x86_115.RAX]=0x112233445566FF7F
        machine.step(x86_115.decode(window([0x66,0x98]),0))
        self.assertEqual(machine.regs[x86_115.RAX],0x112233445566007F)
    def test_cwde_control_still_sign_extends_ax_into_eax(self):
        machine=x86_115.Machine(None)
        machine.regs[x86_115.RAX]=0x1122334455667780
        machine.step(x86_115.decode(window([0x98]),0))
        self.assertEqual(machine.regs[x86_115.RAX],0x7780)
if __name__=="__main__":
    unittest.main()
