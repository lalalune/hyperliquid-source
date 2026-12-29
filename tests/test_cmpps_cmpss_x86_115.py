import pathlib, struct, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def lanes(*values):
    return int.from_bytes(b"".join(struct.pack("<f", v) for v in values), "little")


class CmppsCmpssTests(unittest.TestCase):
    def step(self, raw, dest, source):
        machine = x86_115.Machine(None)
        machine.xmm[0], machine.xmm[1] = dest, source
        machine.step(x86_115.decode(window(raw), 0))
        return machine.xmm[0]

    def test_cmpps_predicates(self):
        dest = lanes(1.0, 2.0, float("nan"), -0.0)
        source = lanes(1.0, 3.0, 1.0, 0.0)
        # 0F C2 C1 ib cmpps xmm0, xmm1, ib: eq / lt / unord lanes.
        self.assertEqual(self.step([0x0F, 0xC2, 0xC1, 0], dest, source),
                         0xFFFFFFFF | 0xFFFFFFFF << 96)
        self.assertEqual(self.step([0x0F, 0xC2, 0xC1, 1], dest, source),
                         0xFFFFFFFF << 32)
        self.assertEqual(self.step([0x0F, 0xC2, 0xC1, 3], dest, source),
                         0xFFFFFFFF << 64)
        # neq is true for the unordered lane as well as unequal lanes.
        self.assertEqual(self.step([0x0F, 0xC2, 0xC1, 4], dest, source),
                         0xFFFFFFFF << 32 | 0xFFFFFFFF << 64)

    def test_cmpss_preserves_upper_lanes_and_masks_imm(self):
        dest = lanes(2.0, 9.0, 9.0, 9.0)
        source = lanes(3.0, 1.0, 1.0, 1.0)
        # F3 0F C2 C1 02 cmpless xmm0, xmm1; imm 0x0A masks to predicate 2.
        for imm in (2, 0x0A):
            result = self.step([0xF3, 0x0F, 0xC2, 0xC1, imm], dest, source)
            self.assertEqual(result, dest & ~0xFFFFFFFF | 0xFFFFFFFF)

    def test_existing_cmppd_and_cmpsd_unchanged(self):
        dest = struct.unpack("<Q", struct.pack("<d", 1.0))[0]
        source = struct.unpack("<Q", struct.pack("<d", 2.0))[0]
        # 66 0F C2 C1 02 cmplepd and F2 0F C2 C1 00 cmpeqsd.
        self.assertEqual(self.step([0x66, 0x0F, 0xC2, 0xC1, 2], dest, source),
                         (1 << 128) - 1)  # high lane is 0.0 <= 0.0
        self.assertEqual(self.step([0xF2, 0x0F, 0xC2, 0xC1, 0], dest, source), 0)


if __name__ == "__main__":
    unittest.main()
