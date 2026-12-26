import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['book_insert_ring_115', 'book_peer_links_115', 'const_name_flow_115', 'mid_market_order_builder_115']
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
                row=dec(m,"660f58c1"); self.assertEqual(row.op,"addpd")
                mach=m.Machine(None); mach.xmm[0]=bits(1.0)|bits(2.0)<<64; mach.xmm[1]=bits(3.0)|bits(4.0)<<64
                mach.step(row); self.assertEqual(mach.xmm[0],bits(4.0)|bits(6.0)<<64)
                row=dec(m,"660f5ec1"); self.assertEqual(row.op,"divpd")
                mach=m.Machine(None); mach.xmm[0]=bits(1.0)|bits(2.0)<<64; mach.xmm[1]=bits(4.0)|bits(4.0)<<64
                mach.step(row); self.assertEqual(mach.xmm[0],bits(0.25)|bits(0.5)<<64)
                row=dec(m,"cc"); self.assertEqual(row.op,"int3")
                with self.assertRaises(m.Halt): m.Machine(None).step(row)

if __name__ == "__main__":
    unittest.main()
