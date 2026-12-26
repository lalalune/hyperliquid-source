import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)

class AeskeygenassistTests(unittest.TestCase):
    """AESKEYGENASSIST (66 0F 3A DF) was undecodable; AES round PRs do not cover it."""
    def test_fips197_key_schedule_vector(self):
        # FIPS-197 AES-128 key 2b7e1516 28aed2a6 abf71588 09cf4f3c (byte order
        # as written), Rcon 0x01. g(w3) = SubWord(RotWord(09cf4f3c)) ^ 01000000
        # = 8b84eb01, and SubWord(09cf4f3c) = 8a84eb01... in written byte order.
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        m = x86_115.Machine(None); m.xmm[1] = int.from_bytes(key, "little")
        m.step(decode(bytes([0x66, 0x0F, 0x3A, 0xDF, 0xC1, 0x01])))
        out = m.xmm[0].to_bytes(16, "little")
        # Top dword (broadcast by the usual pshufd 0xff) is g(w3); the dword
        # below it is SubWord(w3). Low half repeats the same for w1=28aed2a6:
        # SubWord(RotWord(28aed2a6)) = 5a... computed from the AES S-box:
        # RotWord ae d2 a6 28 -> S-box  e4 b5 24 34, ^01 -> e5 b5 24 34.
        self.assertEqual(out[12:16], bytes.fromhex("8b84eb01"))
        self.assertEqual(out[8:12], bytes.fromhex("018a84eb"))
        self.assertEqual(out[4:8], bytes.fromhex("e5b52434"))
        self.assertEqual(out[0:4], bytes.fromhex("34e4b524"))
    def test_rcon_only_in_low_byte_and_memory_source(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, bytes(16))  # all-zero source
        m.step(decode(bytes([0x66, 0x0F, 0x3A, 0xDF, 0x00, 0x80])))
        out = m.xmm[0].to_bytes(16, "little")
        # S-box(0)=0x63 everywhere; Rcon 0x80 xors only byte 0 of the
        # RotWord dwords (offsets 4 and 12).
        self.assertEqual(out, bytes([0x63]*4 + [0xE3, 0x63, 0x63, 0x63] +
                                    [0x63]*4 + [0xE3, 0x63, 0x63, 0x63]))
    def test_sbox_spot_values(self):
        # Source dword 0x53..: S-box(0x53)=0xed, S-box(0x00)=0x63.
        m = x86_115.Machine(None)
        m.xmm[1] = int.from_bytes(bytes([0]*4 + [0x53, 0, 0, 0] + [0]*8), "little")
        m.step(decode(bytes([0x66, 0x0F, 0x3A, 0xDF, 0xC1, 0x00])))
        self.assertEqual(m.xmm[0].to_bytes(16, "little")[0], 0xED)
if __name__ == "__main__": unittest.main()
