import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def dirty():
    mem = x86_115.Memory(None)
    mem.stack[:] = bytes(x86_115.STACK_SIZE)
    mem.heap[:] = bytes(x86_115.HEAP_SIZE)
    return mem


class MemoryResetExtentTests(unittest.TestCase):
    """Memory.reset(used) validated nothing: slice semantics made
    reset(-1) refill all but the last heap byte, reset(True)
    refill one byte, and an oversized extent silently refill the
    whole heap, so a caller asking for one extent got another."""

    def test_invalid_extents_refused_before_mutation(self):
        for used in (-1, True, 1.5, x86_115.HEAP_SIZE + 1):
            mem = dirty()
            with self.assertRaises(ValueError):
                mem.reset(used)
            self.assertEqual(bytes(mem.stack),
                             bytes(x86_115.STACK_SIZE))
            self.assertEqual(bytes(mem.heap),
                             bytes(x86_115.HEAP_SIZE))

    def test_genuine_extent_still_works(self):
        mem = dirty()
        mem.reset(16)
        self.assertEqual(bytes(mem.stack),
                         bytes([x86_115.STACK_MARK]) * x86_115.STACK_SIZE)
        self.assertEqual(bytes(mem.heap[:16]),
                         bytes([x86_115.STACK_MARK]) * 16)
        self.assertEqual(bytes(mem.heap[16:32]), bytes(16))


if __name__ == "__main__":
    unittest.main()
