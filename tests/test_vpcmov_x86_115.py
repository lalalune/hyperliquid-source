import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115

HEAP = x86_115.HEAP_BASE


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


def run(raw, xmm=None, mem=None):
    m = x86_115.Machine(None)
    for i, v in (xmm or {}).items():
        m.xmm[i] = v
    if mem is not None:
        m.regs[3] = HEAP
        m.memory.write(HEAP, 16, mem)
    m.step(dec(raw))
    return m


class VpcmovTests(unittest.TestCase):
    def test_decode(self):
        # vpcmov xmm1, xmm2, xmm3, xmm4 = 8f e8 68 a2 cb 40
        row = dec([0x8F, 0xE8, 0x68, 0xA2, 0xCB, 0x40])
        self.assertEqual((row.op, row.size, row.width), ("vpcmov", 6, 16))
        self.assertEqual((row.a, row.b, row.cc, row.target),
                         (("x", 1), ("x", 3), 2, 0x40))

    def test_step_blend(self):
        full = (1 << 128) - 1
        mask = int.from_bytes(bytes([0x0F, 0xF0] * 8), "little")
        m = run([0x8F, 0xE8, 0x68, 0xA2, 0xCB, 0x40],
                {1: 0, 2: full, 3: 0, 4: mask})
        self.assertEqual(m.xmm[1], ~mask & full)
        m = run([0x8F, 0xE8, 0x68, 0xA2, 0xCB, 0x40],
                {1: 0, 2: 0, 3: full, 4: mask})
        self.assertEqual(m.xmm[1], mask)

    def test_step_memory_source(self):
        # vpcmov xmm1, xmm2, [rbx], xmm4 = 8f e8 68 a2 0b 40
        second = int.from_bytes(bytes(range(16, 32)), "little")
        m = run([0x8F, 0xE8, 0x68, 0xA2, 0x0B, 0x40],
                {1: 0, 2: 0, 4: (1 << 128) - 1}, mem=second)
        self.assertEqual(m.xmm[1], second)

    def test_other_forms_rejected(self):
        # pp!=00, L=1, and opcode A3 (VPPERM) are not VPCMOV here;
        # plain 8F /0 still decodes as POP.
        for raw in ([0x8F, 0xE8, 0x69, 0xA2, 0xCB, 0x40],
                    [0x8F, 0xE8, 0x6C, 0xA2, 0xCB, 0x40],
                    [0x8F, 0xE8, 0x68, 0xA3, 0xCB, 0x40]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)
        self.assertEqual(dec([0x8F, 0x00]).op, "popm")


if __name__ == "__main__":
    unittest.main()
