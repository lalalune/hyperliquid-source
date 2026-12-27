import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import open_order_threshold_115 as cpu
def dec(code, va=0x1000):
    return cpu.decode_one(bytes(code)+bytes(16), 0, va)
class LeaRegisterTests(unittest.TestCase):
    def test_lea_register_refused(self):
        # 8d c1 lea eax, ecx: LEA source must be memory, mod=3 is #UD
        with self.assertRaises(cpu.EvidenceError): dec([0x8d,0xc1])
    def test_lea_register_rexw_refused(self):
        with self.assertRaises(cpu.EvidenceError): dec([0x48,0x8d,0xc1])
    def test_lea_register_66_refused(self):
        with self.assertRaises(cpu.EvidenceError): dec([0x66,0x8d,0xc1])
    def test_memory_controls(self):
        self.assertEqual(dec([0x8d,0x01]).op,"lea")          # lea eax,[rcx]
        self.assertEqual(dec([0x48,0x8d,0x05,0,0,0,0]).op,"lea")  # lea rax,[rip]
        self.assertEqual(dec([0x8d,0x04,0x25,0,0,0,0]).op,"lea")  # lea eax,[abs]
if __name__=="__main__": unittest.main()
