import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115

HEAP = x86_115.HEAP_BASE


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


def run(raw, mem=None):
    m = x86_115.Machine(None)
    m.regs[3] = HEAP
    if mem is not None:
        m.memory.write(HEAP, 16, mem)
    m.step(dec(raw))
    return m


class VlddquTests(unittest.TestCase):
    def test_decode(self):
        # vlddqu xmm1, [rbx] = c5 fb f0 0b
        row = dec([0xC5, 0xFB, 0xF0, 0x0B])
        self.assertEqual((row.op, row.size, row.width), ("vlddqu", 4, 16))
        self.assertEqual(row.a, ("x", 1))

    def test_step_load(self):
        value = int.from_bytes(bytes(range(16)), "little")
        m = run([0xC5, 0xFB, 0xF0, 0x0B], mem=value)
        self.assertEqual(m.xmm[1], value)

    def test_step_extended_register(self):
        # vlddqu xmm9, [rbx] = c5 7b f0 0b (VEX.R inverted)
        value = int.from_bytes(bytes(range(16, 32)), "little")
        m = run([0xC5, 0x7B, 0xF0, 0x0B], mem=value)
        self.assertEqual(m.xmm[9], value)

    def test_other_forms_rejected(self):
        # L=1 (ymm), pp!=11, VEX.vvvv!=1111, register source, and
        # legacy LDDQU (f2 0f f0) are not VLDDQU here.
        for raw in ([0xC5, 0xFF, 0xF0, 0x0B],
                    [0xC5, 0xF9, 0xF0, 0x0B],
                    [0xC5, 0xEB, 0xF0, 0x0B],
                    [0xC5, 0xFB, 0xF0, 0xCB],
                    [0xF2, 0x0F, 0xF0, 0x0B]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
