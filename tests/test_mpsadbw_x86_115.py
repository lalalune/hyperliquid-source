import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


# Dest bytes 0..15; source byte groups [10,0,10,0], [1,2,3,4],
# [255]*4, [5]*4 (little-endian).
DEST = int.from_bytes(bytes(range(16)), "little")
SRC = int.from_bytes(bytes([10, 0, 10, 0, 1, 2, 3, 4,
                            255, 255, 255, 255, 5, 5, 5, 5]), "little")


class MpsadbwTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        m.xmm[0] = DEST
        m.xmm[1] = SRC
        return m

    def test_imm0_sliding_windows(self):
        # 66 0F 3A 42 /r ib: word j sums |dest[j+k] - src[k]|, k=0..3.
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x3A, 0x42, 0xC1, 0x00]))
        self.assertEqual(m.xmm[0], 0x00160016001600160016001600160016)

    def test_imm_selects_dest_and_source_offsets(self):
        # imm 5: dest offset 4 (bit 2), source group 1 (bits 1:0).
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x3A, 0x42, 0xC1, 0x05]))
        self.assertEqual(m.xmm[0], 0x002800240020001C001800140010000C)
        # imm 7: dest offset 4, source group 3.
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x3A, 0x42, 0xC1, 0x07]))
        self.assertEqual(m.xmm[0], 0x001E001A00160012000E000A00060004)

    def test_high_imm_bits_ignored_and_memory_source(self):
        # imm 0x1B uses only bits 2:0 (=3): dest offset 0, group 3.
        m = self.machine()
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, SRC.to_bytes(16, "little"))
        m.step(dec([0x66, 0x0F, 0x3A, 0x42, 0x00, 0x1B]))
        self.assertEqual(m.xmm[0], 0x000E000A0006000400040006000A000E)

    def test_wrong_prefix_refused(self):
        for raw in ([0x0F, 0x3A, 0x42, 0xC1, 0x00],
                    [0xF2, 0x0F, 0x3A, 0x42, 0xC1, 0x00],
                    [0xF3, 0x0F, 0x3A, 0x42, 0xC1, 0x00]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
