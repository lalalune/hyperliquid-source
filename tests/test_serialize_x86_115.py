import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)
def bits(v): return struct.unpack("<Q", struct.pack("<d", v))[0]

class SerializeTests(unittest.TestCase):
    def test_decode_and_step_is_state_preserving(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x1234
        m.xmm[0] = 0x5678
        m.cf = m.zf = True
        row = dec([0x0F,0x01,0xE8])
        self.assertEqual(row.size, 3)
        m.step(row)
        self.assertEqual(m.regs[x86_115.RAX], 0x1234)
        self.assertEqual(m.xmm[0], 0x5678)
        self.assertTrue(m.cf and m.zf)
    def test_prefixed_forms_refused(self):
        for raw in ([0x66,0x0F,0x01,0xE8],[0xF2,0x0F,0x01,0xE8],[0xF3,0x0F,0x01,0xE8]):
            with self.assertRaises(x86_115.EvidenceError): dec(raw)
if __name__ == "__main__": unittest.main()
