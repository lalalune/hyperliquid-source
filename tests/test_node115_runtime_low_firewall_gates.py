"""Offline controls for the lower-address firewall decision packet."""
import importlib.util
from pathlib import Path
import unittest
P = Path(__file__).resolve().parents[1]/'research/work-items/RE-012-node115-runtime-low-firewall-gates/verify.py'
spec=importlib.util.spec_from_file_location('firewall_gates',P)
v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
class FirewallGates(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.im=v.load_image()
    def test_native_boundaries_and_mutations(self):
        v.audit(self.im)
        self.assertGreater(v.controls(self.im),80)
    def test_all_byte_modes_and_unsigned_threshold(self):
        rows=v.vectors(self.im)
        self.assertEqual(len(rows),12800)
        for mode in range(256):
            part=rows[mode*50:(mode+1)*50]
            self.assertEqual(set(part)=={0},mode in (1,2,16,18))
        self.assertEqual(rows[:10],bytes([1,1,1,1,1,1,2,3,2,3]))
    def test_boundary_and_branch_corruption(self):
        for addr in (0x4d57094,0x4d57096,0x4d56d41,0x4d56dab):
            with self.assertRaises(ValueError):
                v.audit(self.im,{addr:v.read(self.im,addr,1)[0]^1})
    def test_redirected_callee(self):
        pc=0x4d570ae
        wrong=(0x64e0990-(pc+6)).to_bytes(4,'little',signed=True)
        with self.assertRaises(ValueError):
            v.audit(self.im,{pc+2+i:b for i,b in enumerate(wrong)})
if __name__=='__main__': unittest.main()
