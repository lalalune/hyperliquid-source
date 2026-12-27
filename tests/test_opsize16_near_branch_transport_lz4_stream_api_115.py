import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_lz4_stream_api_115 as cpu
class Img:
    def __init__(self, data):
        self.data = data; self.patches = {}; self.cache = {}
    def byte(self, va): return self.data[va - 0x1000]
    def window(self, va, n=16): return bytes(self.byte(va + i) for i in range(n))
def dec(code, va=0x1000):
    return cpu.decode(Img(bytes(code)+bytes(16)), va)
class NearBranch16Tests(unittest.TestCase):
    def test_jcc_rel16_refused(self):
        with self.assertRaises(cpu.Fault): dec([0x66,0x0f,0x84,0x01,0x00])
        with self.assertRaises(cpu.Fault): dec([0x66,0x0f,0x85,0x01,0x00])
    def test_call_jmp_rel16_refused(self):
        with self.assertRaises(cpu.Fault): dec([0x66,0xe8,0x01,0x00])
        with self.assertRaises(cpu.Fault): dec([0x66,0xe9,0x01,0x00])
    def test_plain_controls(self):
        self.assertEqual(dec([0x0f,0x84,0x01,0,0,0]).op,"jcc")
        self.assertEqual(dec([0xe8,0x01,0,0,0]).op,"call")
        self.assertEqual(dec([0xe9,0x01,0,0,0]).op,"jmp")
        self.assertEqual(dec([0xeb,0x01]).op,"jmp")
    def test_rexw_control(self):
        self.assertEqual(dec([0x66,0x48,0xe8,0x01,0,0,0]).op,"call")
if __name__=="__main__": unittest.main()
