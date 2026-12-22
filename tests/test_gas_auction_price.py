"""Exact-type controls for the node #115 gas auction price helpers."""
import math
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import gas_auction_price as packet


class ExactTypeControls(unittest.TestCase):
    def test_valid_spellings_unchanged(self):
        self.assertEqual(packet.to_float(0x3FF0000000000000), 1.0)
        # Wide exact integers still wrap at qword width.
        self.assertEqual(
            packet.to_float((1 << 64) + 0x3FF0000000000000), 1.0)
        self.assertEqual(packet.to_bits(1.0), 0x3FF0000000000000)
        self.assertEqual(packet.to_bits(-0.0), 0x8000000000000000)
        self.assertEqual(packet.fdiv(1.0, 4.0), 0.25)
        self.assertTrue(math.isinf(packet.fdiv(1.0, 0.0)))
        self.assertTrue(math.isnan(packet.fdiv(0.0, 0.0)))

    def test_non_exact_spellings_refused(self):
        class SneakyBits(int):
            def __and__(self, other):
                return 0x3FF0000000000000 & other

        class FloatSubclass(float):
            pass

        # bool aliased 1, SneakyBits(0) spelled the bits of 1.0,
        # and int/bool operands were silently widened to doubles.
        for fn, args in ((packet.to_float, (True,)),
                         (packet.to_float, (SneakyBits(0),)),
                         (packet.to_float, (1.0,)),
                         (packet.to_bits, (1,)),
                         (packet.to_bits, (True,)),
                         (packet.to_bits, (FloatSubclass(1.0),)),
                         (packet.fdiv, (1, 2)),
                         (packet.fdiv, (True, 1.0)),
                         (packet.fdiv, (FloatSubclass(1.0), 2.0))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

    def test_reset_used_exact_heap_count(self):
        memory = packet.Memory(None)
        memory.heap[0] = 0
        memory.reset(4)
        self.assertEqual(memory.heap[:4], bytes([packet.STACK_MARK]) * 4)
        memory.reset()
        self.assertEqual(len(memory.heap), packet.HEAP_SIZE)

        class SneakyUsed(int):
            pass

        for used in (True, SneakyUsed(4), 1.0, -1, packet.HEAP_SIZE + 1):
            with self.assertRaisesRegex(ValueError, 'exact'):
                packet.Memory(None).reset(used)


if __name__ == '__main__':
    unittest.main()
