import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)
class MaskmovdquTests(unittest.TestCase):
    """MASKMOVDQU (66 0F F7) was undecodable in the shared interpreter."""
    def test_masked_bytes_only(self):
        m=x86_115.Machine(None)
        addr=x86_115.HEAP_BASE+0x100
        m.memory.put_bytes(addr, bytes([0xEE]*16))
        m.regs[x86_115.RDI]=addr
        m.xmm[0]=int.from_bytes(bytes(range(16)),"little")
        m.xmm[1]=int.from_bytes(bytes([0x80,0x00,0xFF,0x7F]+[0x80]*12),"little")
        m.step(decode(bytes([0x66,0x0F,0xF7,0xC1])))
        self.assertEqual(m.memory.bytes_at(addr,16), bytes([0,0xEE,2,0xEE]+list(range(4,16))))
    def test_zero_mask_writes_nothing(self):
        m=x86_115.Machine(None)
        m.regs[x86_115.RDI]=0x1234  # unmapped: no selected byte, no fault
        m.xmm[0]=(1<<128)-1; m.xmm[1]=0
        m.step(decode(bytes([0x66,0x0F,0xF7,0xC1])))
    def test_memory_operand_refused(self):
        with self.assertRaises(x86_115.EvidenceError):
            decode(bytes([0x66,0x0F,0xF7,0x01]))  # maskmovdqu xmm0,[rcx]
if __name__=="__main__": unittest.main()
