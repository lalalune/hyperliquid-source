import importlib, pathlib, struct, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['book_insert_ring_115', 'book_peer_links_115', 'const_name_flow_115', 'mid_market_order_builder_115', 'oi_cap_predicate_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
def bits(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]
class CmppdPunpcklqdqTest(unittest.TestCase):
    def test_ops(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                # punpcklqdq xmm1, xmm2: low qword of each
                row = dec(m, "660f6cca")
                self.assertEqual(row.op, "punpcklqdq")
                mach = m.Machine(None)
                mach.xmm[1] = 0x2222222222222222_1111111111111111
                mach.xmm[2] = 0x4444444444444444_3333333333333333
                mach.step(row)
                self.assertEqual(mach.xmm[1], 0x3333333333333333_1111111111111111)
                # cmppd predicates 0-7: lanes (1.0 vs 2.0) and (NaN vs 2.0)
                expect = [0, 1, 1, 2, 3, 2, 2, 1]  # bitmask of true lanes
                for pred in range(8):
                    row = dec(m, "660fc2ca%02x" % pred)
                    self.assertEqual(row.op, "cmppd")
                    mach = m.Machine(None)
                    mach.xmm[1] = bits(float("nan")) << 64 | bits(1.0)
                    mach.xmm[2] = bits(2.0) << 64 | bits(2.0)
                    mach.step(row)
                    want = (0xFFFFFFFFFFFFFFFF if expect[pred] & 1 else 0) | \
                           (0xFFFFFFFFFFFFFFFF << 64 if expect[pred] & 2 else 0)
                    self.assertEqual(mach.xmm[1], want, (name, pred))
                # equal lanes: EQ/LE/NLT/NLE/ORD true, LT/UNORD/NEQ false
                for pred, hit in [(0,1),(1,0),(2,1),(3,0),(4,0),(5,1),(6,0),(7,1)]:
                    row = dec(m, "660fc2ca%02x" % pred)
                    mach = m.Machine(None)
                    mach.xmm[1] = bits(3.0) << 64 | bits(3.0)
                    mach.xmm[2] = bits(3.0) << 64 | bits(3.0)
                    mach.step(row)
                    self.assertEqual(mach.xmm[1], 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF if hit else 0, (name, pred))
if __name__ == "__main__":
    unittest.main()
