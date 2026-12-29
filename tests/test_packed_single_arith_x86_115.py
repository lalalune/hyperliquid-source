import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, n: data[va:va + n], 0)


def lanes(values):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
               for i, v in enumerate(values))


def step(opcode, left, right):
    machine = x86_115.Machine(None)
    machine.xmm[0], machine.xmm[1] = lanes(left), lanes(right)
    machine.step(dec([0x0F, opcode, 0xC1]))
    return [struct.unpack("<f", struct.pack("<I", machine.xmm[0] >> (32 * i) & 0xFFFFFFFF))[0]
            for i in range(4)]


class PackedSingleArithTests(unittest.TestCase):
    def test_decode_plain_forms(self):
        for opcode, op in ((0x58, "addps"), (0x59, "mulps"), (0x5C, "subps"),
                           (0x5D, "minps"), (0x5E, "divps"), (0x5F, "maxps")):
            self.assertEqual(dec([0x0F, opcode, 0xC1]).op, op, hex(opcode))

    def test_arith_lanes(self):
        self.assertEqual(step(0x58, [1.5, -2.0, 0.0, 2.0**100], [0.5, 2.0, -0.0, 2.0**100]),
                         [2.0, 0.0, 0.0, 2.0**101])
        self.assertEqual(step(0x5C, [1.5, 2.0, 0.0, -1.0], [0.5, 2.0, 0.0, -1.0]),
                         [1.0, 0.0, 0.0, 0.0])
        self.assertEqual(step(0x59, [1.5, -2.0, 3.0, 0.5], [2.0, 2.0, -3.0, 0.0]),
                         [3.0, -4.0, -9.0, 0.0])
        result = step(0x5E, [3.0, 1.0, -1.0, 0.0], [2.0, 0.0, 0.0, 0.0])
        self.assertEqual(result[:3], [1.5, float("inf"), float("-inf")])
        self.assertTrue(result[3] != result[3])

    def test_min_max_second_operand_wins_unordered_and_equal(self):
        nan = float("nan")
        self.assertEqual(step(0x5D, [1.0, nan, 2.0, -0.0], [2.0, 3.0, nan, 0.0])[0], 1.0)
        result = step(0x5D, [1.0, nan, 2.0, -0.0], [2.0, 3.0, nan, 0.0])
        self.assertEqual(result[1], 3.0)
        self.assertTrue(result[2] != result[2])
        self.assertEqual(struct.pack("<f", result[3]), struct.pack("<f", 0.0))
        result = step(0x5F, [1.0, nan, 2.0, 0.0], [2.0, 3.0, nan, -0.0])
        self.assertEqual(result[:2], [2.0, 3.0])
        self.assertTrue(result[2] != result[2])
        self.assertEqual(struct.pack("<f", result[3]), struct.pack("<f", -0.0))

    def test_nan_operand_quieted(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = 0x7F800001  # signaling NaN, payload 1
        machine.xmm[1] = lanes([1.0, 0, 0, 0])
        machine.step(dec([0x0F, 0x58, 0xC1]))
        self.assertEqual(machine.xmm[0] & 0xFFFFFFFF, 0x7FC00001)


if __name__ == "__main__":
    unittest.main()
