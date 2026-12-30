import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115

HEAP = x86_115.HEAP_BASE
RAW = [0xC4, 0xE2, 0x68, 0xD2, 0xCB]
RAWS = [0xC4, 0xE2, 0x68, 0xD3, 0xCB]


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


class VpdpwuudTests(unittest.TestCase):
    def test_decode(self):
        # vpdpwuud xmm1, xmm2, xmm3 / vpdpwuuds form, VEX map 2 opcode D2/D3
        row = dec(RAW)
        self.assertEqual((row.op, row.size, row.width), ("vpdpwuud", 5, 16))
        self.assertEqual((row.a, row.b, row.cc), (("x", 1), ("x", 3), 2))
        self.assertEqual(dec(RAWS).op, "vpdpwuuds")

    def test_step_dot_product(self):
        m = run(RAW, {1: 554597137618297107207042367498, 2: 118841639308487543496363999235, 3: 51922889359603668999865912158191621})
        self.assertEqual(m.xmm[1], 5192772229927727961704491867177009)

    def test_step_saturation_and_memory(self):
        # S form saturates lane 0 at 2^31-1; plain form wraps.
        # Second source from memory: vpdpwuud xmm1, xmm2, [rbx]
        raw_mem = [0xC4, 0xE2, 0x68, 0xD2, 0x0B]
        m = run(raw_mem, {1: 2147483647, 2: 2147450879}, mem=2147450879)
        self.assertEqual(m.xmm[1] & 0xFFFFFFFF, 4294836225)
        raws_mem = [0xC4, 0xE2, 0x68, 0xD3, 0x0B]
        m = run(raws_mem, {1: 2147483647, 2: 2147450879}, mem=2147450879)
        self.assertEqual(m.xmm[1] & 0xFFFFFFFF, 0x7FFFFFFF)

    def test_other_forms_rejected(self):
        # Wrong pp, L=1 (ymm), W=1, and opcode D4 are not vpdpwuud here.
        for raw in ([0xC4, 0xE2, 0x69, 0xD2, 0xCB],
                    [0xC4, 0xE2, 0x6c, 0xD2, 0xCB],
                    [0xC4, 0xE2, 0xe8, 0xD2, 0xCB],
                    [0xC4, 0xE2, 0x68, 0xD4, 0xCB]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
