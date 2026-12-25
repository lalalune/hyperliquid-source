import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


class PaddTests(unittest.TestCase):
    def machine(self, left, right):
        m = x86_115.Machine(None)
        m.xmm[0] = left
        m.xmm[1] = right
        return m

    def test_paddb_wraps_each_byte_lane(self):
        # 66 0F FC is PADDB xmm, xmm/m128; no padd* arm existed in
        # the vector map, so this was "undecodable opcode". Byte
        # lanes [FF,80,7F,00,10,20,30,40,50,60,70,7F,80,90,A0,FF]
        # plus [01,01,01,FF,F0,E0,D0,C0,01,02,03,04,05,06,07,02]
        # wrap per lane (FF+01=00, not a carry into the next lane).
        m = self.machine(0xFFA090807F70605040302010007F80FF,
                         0x0207060504030201C0D0E0F0FF010101)
        step(m, [0x66, 0x0F, 0xFC, 0xC1])  # paddb xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x01A796858373625100000000FF808100)

    def test_paddw_wraps_each_word_lane(self):
        # 66 0F FD is PADDW xmm, xmm/m128. Word lanes
        # [FFFF,8000,7FFF,0000,1234,8001,FFFE,00FF] plus
        # [0001,0001,0001,FFFF,4321,7FFF,0002,FF01] wrap per lane.
        m = self.machine(0x00FFFFFE8001123400007FFF8000FFFF,
                         0xFF0100027FFF4321FFFF000100010001)
        step(m, [0x66, 0x0F, 0xFD, 0xC1])  # paddw xmm0, xmm1
        self.assertEqual(m.xmm[0], 0x0000000000005555FFFF800080010000)

    def test_paddd_wraps_each_dword_lane(self):
        # 66 0F FE is PADDD xmm, xmm/m128. Dword lanes
        # [FFFFFFFF,80000000,7FFFFFFF,00000000] plus
        # [00000001,00000001,00000001,FFFFFFFF] wrap per lane.
        m = self.machine(0x000000007FFFFFFF80000000FFFFFFFF,
                         0xFFFFFFFF000000010000000100000001)
        step(m, [0x66, 0x0F, 0xFE, 0xC1])  # paddd xmm0, xmm1
        self.assertEqual(m.xmm[0], 0xFFFFFFFF800000008000000100000000)

    def test_paddq_wraps_each_qword_lane(self):
        # 66 0F D4 is PADDQ xmm, xmm/m128. Qword lanes
        # [FFFFFFFFFFFFFFFF,8000000000000000] plus
        # [0000000000000001,7FFFFFFFFFFFFFFF] wrap per lane.
        m = self.machine(0x8000000000000000FFFFFFFFFFFFFFFF,
                         0x7FFFFFFFFFFFFFFF0000000000000001)
        step(m, [0x66, 0x0F, 0xD4, 0xC1])  # paddq xmm0, xmm1
        self.assertEqual(m.xmm[0], 0xFFFFFFFFFFFFFFFF0000000000000000)

    def test_memory_source(self):
        m = self.machine(0x000000007FFFFFFF80000000FFFFFFFF, 0)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE,
                           (0xFFFFFFFF000000010000000100000001).to_bytes(16, "little"))
        step(m, [0x66, 0x0F, 0xFE, 0x00])  # paddd xmm0, [rax]
        self.assertEqual(m.xmm[0], 0xFFFFFFFF800000008000000100000000)

    def test_sibling_pcmpeqb_unchanged(self):
        m = self.machine(0xFFA090807F70605040302010007F80FF,
                         0xFFA090807F70605040302010007F80FF)
        step(m, [0x66, 0x0F, 0x74, 0xC1])  # pcmpeqb xmm0, xmm1
        self.assertEqual(m.xmm[0], (1 << 128) - 1)


if __name__ == "__main__":
    unittest.main()
