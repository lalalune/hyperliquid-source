import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['mid_market_order_builder_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):

    def test_op(self):
        import struct
        bits=lambda x: struct.unpack("<Q",struct.pack("<d",x))[0]
        for name in MODULES:
            with self.subTest(name):
                m=importlib.import_module(name)
                row=dec(m,"f20f5ec1"); self.assertEqual(row.op,"divsd")
                mach=m.Machine(None); mach.xmm[0]=bits(1.0); mach.xmm[1]=bits(4.0)
                mach.step(row); self.assertEqual(mach.xmm[0]&((1<<64)-1),bits(0.25))

if __name__ == "__main__":
    unittest.main()
