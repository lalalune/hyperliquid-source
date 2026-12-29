import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)
def bits(v): return struct.unpack("<Q", struct.pack("<d", v))[0]

class EnqcmdTests(unittest.TestCase):
    def test_copies_64_bytes_and_clears_zf(self):
        for prefix in (0xF2, 0xF3):  # enqcmd / enqcmds
            m = x86_115.Machine(None)
            src, dst = x86_115.HEAP_BASE, x86_115.HEAP_BASE + 0x1000
            payload = bytes(range(64))
            m.memory.put_bytes(src, payload)
            m.memory.put_bytes(dst - 1, b"\xAA" + bytes(64) + b"\xBB")
            m.regs[x86_115.RAX] = dst
            m.regs[x86_115.RBX] = src
            m.zf = True
            m.step(dec([prefix,0x0F,0x38,0xF8,0x03]))  # enqcmd rax, [rbx]
            self.assertEqual(m.memory.bytes_at(dst, 64), payload)
            self.assertEqual(m.memory.bytes_at(dst - 1, 1), b"\xAA")
            self.assertEqual(m.memory.bytes_at(dst + 64, 1), b"\xBB")
            self.assertFalse(m.zf)
            self.assertNotIn("zf", m.unsupported_flags)
            self.assertTrue({"cf","of","sf","pf","af"} <= m.unsupported_flags)
    def test_register_source_and_wrong_prefix_refused(self):
        for raw in ([0xF2,0x0F,0x38,0xF8,0xD8],[0xF3,0x0F,0x38,0xF8,0xD8],
                    [0x0F,0x38,0xF8,0x03],[0x66,0x0F,0x38,0xF8,0x03]):
            with self.assertRaises(x86_115.EvidenceError): dec(raw)
if __name__ == "__main__": unittest.main()
