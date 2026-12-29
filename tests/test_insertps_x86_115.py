import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


# Dword lanes dest [1,2,3,4], source [10,20,30,40].
DEST = 0x00000004000000030000000200000001
SRC = 0x000000280000001E000000140000000A


class InsertpsTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        m.xmm[0] = DEST
        m.xmm[1] = SRC
        return m

    def test_insert_lane_select(self):
        # 66 0F 3A 21 /r ib: imm8[7:6] source lane, imm8[5:4] dest lane,
        # imm8[3:0] zero mask. 0xD5 = src lane 3 (40) into dest lane 1,
        # then zero lane 0 (mask bit 0) and lane 2 (mask bit 2).
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x3A, 0x21, 0xC1, 0xD5]))
        self.assertEqual(m.xmm[0], 0x00000004000000000000002800000000)
        # imm8 0x00 copies source lane 0 into dest lane 0, no zeroing.
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x3A, 0x21, 0xC1, 0x00]))
        self.assertEqual(m.xmm[0], 0x0000000400000003000000020000000A)

    def test_zero_mask_applies_after_insert(self):
        # Insert source lane 0 into dest lane 2 (imm8 0x20) with the
        # zero-mask bit for lane 2 set (imm8 0x24): the inserted lane
        # is zeroed, the other lanes keep their values.
        m = self.machine()
        m.step(dec([0x66, 0x0F, 0x3A, 0x21, 0xC1, 0x24]))
        self.assertEqual(m.xmm[0], 0x00000004000000000000000200000001)

    def test_memory_source_and_wrong_prefix_refused(self):
        # Memory source is a single dword; imm8[7:6] does not select
        # within it. imm8 0x30 inserts it into dest lane 3.
        m = self.machine()
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, (99).to_bytes(4, "little"))
        m.step(dec([0x66, 0x0F, 0x3A, 0x21, 0x00, 0x30]))
        self.assertEqual(m.xmm[0], 0x00000063000000030000000200000001)
        for raw in ([0x0F, 0x3A, 0x21, 0xC1, 0x00],
                    [0xF2, 0x0F, 0x3A, 0x21, 0xC1, 0x00],
                    [0xF3, 0x0F, 0x3A, 0x21, 0xC1, 0x00]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
