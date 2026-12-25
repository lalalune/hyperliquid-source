import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['book_insert_ring_115', 'book_peer_links_115', 'const_name_flow_115', 'mid_market_order_builder_115', 'oi_fold_scale_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):
    def test_op(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                row = dec(m, "480fc8")
                self.assertEqual(row.op, "bswap")
                mach = m.Machine(None)
                mach.regs[0] = 0x0102030405060708
                mach.step(row)
                self.assertEqual(mach.regs[0], 0x0807060504030201)
                row = dec(m, "660f60ca")
                self.assertEqual(row.op, "punpcklbw")
                mach.xmm[1] = 0x0807060504030201
                mach.xmm[2] = 0x1817161514131211
                mach.step(row)
                self.assertEqual(mach.xmm[1], 0x1812081107100610_050F040E030D020C if False else int.from_bytes(bytes(b for p in zip(bytes(range(1,9)), bytes(range(0x11,0x19))) for b in p), "little"))
                row = dec(m, "660f76ca")
                self.assertEqual(row.op, "pcmpeqd")
                mach.xmm[1] = 0x00000002_00000001_00000002_00000001
                mach.xmm[2] = 0x00000002_00000003_00000002_00000001
                mach.step(row)
                self.assertEqual(mach.xmm[1], 0xFFFFFFFF_00000000_FFFFFFFF_FFFFFFFF)
                row = dec(m, "660f74ca")
                self.assertEqual(row.op, "pcmpeqb")
                mach.xmm[1] = 0x0102030405060708_0102030405060708
                mach.xmm[2] = 0x0102030405060708_0902030405060708
                mach.step(row)
                self.assertEqual(mach.xmm[1] & (1<<64)-1, 0xFF00FFFF_FFFFFFFF if False else int.from_bytes(bytes(0xFF if a==b else 0 for a,b in zip(bytes(range(8,0,-1)), [8,7,6,5,4,3,2,9])), "little"))
if __name__ == "__main__":
    unittest.main()
