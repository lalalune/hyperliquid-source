import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import fees_credit_distribution_115 as cpu
def dec(code, va=0x1000):
    return cpu.decode_one(bytes(code)+bytes(16), 0, va)
class NearBranch16Tests(unittest.TestCase):
    def test_jcc_rel16_refused(self):
        # 66 0f 84 01 00 is je rel16 (5 bytes, objdump-verified), not je rel32
        with self.assertRaises(cpu.EvidenceError): dec([0x66,0x0f,0x84,0x01,0x00])
        with self.assertRaises(cpu.EvidenceError): dec([0x66,0x0f,0x85,0x01,0x00])
    def test_call_jmp_rel16_refused(self):
        # 66 e8 01 00 callw / 66 e9 01 00 jmpw rel16, not rel32
        with self.assertRaises(cpu.EvidenceError): dec([0x66,0xe8,0x01,0x00])
        with self.assertRaises(cpu.EvidenceError): dec([0x66,0xe9,0x01,0x00])
    def test_plain_controls(self):
        self.assertEqual(dec([0x0f,0x84,0x01,0,0,0]).op,"je")
        self.assertEqual(dec([0xe8,0x01,0,0,0]).op,"call")
        self.assertEqual(dec([0xe9,0x01,0,0,0]).op,"jmp")
        self.assertEqual(dec([0xeb,0x01]).op,"jmp")
    def test_rexw_control(self):
        # 66 48 e8: REX.W wins over 66h, still call rel32
        self.assertEqual(dec([0x66,0x48,0xe8,0x01,0,0,0]).op,"call")
if __name__=="__main__": unittest.main()
