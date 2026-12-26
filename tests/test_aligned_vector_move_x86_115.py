import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402

DATA = bytes(range(16))


class FakeImage:
    blob = b""

    def offset(self, va):
        raise x86_115.EvidenceError("no image")


def step(code, addr):
    mach = x86_115.Machine(FakeImage())
    mach.regs[x86_115.RAX] = addr
    mach.memory.put_bytes(x86_115.HEAP_BASE, DATA + DATA)
    mach.xmm[1] = int.from_bytes(DATA, "little")
    row = x86_115.decode(lambda va, n: (code + b"\x90" * 16)[:n], 0x1000)
    mach.step(row)
    return mach


class AlignedVectorMoveTests(unittest.TestCase):
    """MOVAPS/MOVAPD (0F 28/29) and MOVDQA (66 0F 6F/7F) fault on a
    memory operand that is not 16-byte aligned. The shared decoder
    folded them into the unaligned MOVUPS/MOVDQU move, so an
    unaligned aligned-form access executed instead of refusing."""

    def test_unaligned_movaps_load_refused(self):
        with self.assertRaises(x86_115.Halt):
            step(b"\x0f\x28\x00", x86_115.HEAP_BASE + 1)

    def test_unaligned_movapd_store_refused(self):
        with self.assertRaises(x86_115.Halt):
            step(b"\x66\x0f\x29\x08", x86_115.HEAP_BASE + 8)

    def test_unaligned_movdqa_load_refused(self):
        with self.assertRaises(x86_115.Halt):
            step(b"\x66\x0f\x6f\x00", x86_115.HEAP_BASE + 4)

    def test_aligned_movaps_load_still_works(self):
        mach = step(b"\x0f\x28\x00", x86_115.HEAP_BASE)
        self.assertEqual(mach.xmm[0], int.from_bytes(DATA, "little"))

    def test_unaligned_movups_and_movdqu_still_work(self):
        mach = step(b"\x0f\x10\x00", x86_115.HEAP_BASE + 1)
        self.assertEqual(mach.xmm[0],
                         int.from_bytes(DATA[1:] + b"\x00", "little"))
        mach = step(b"\xf3\x0f\x6f\x00", x86_115.HEAP_BASE + 1)
        self.assertEqual(mach.xmm[0],
                         int.from_bytes(DATA[1:] + b"\x00", "little"))
        mach = step(b"\x66\x0f\x10\x00", x86_115.HEAP_BASE + 1)
        self.assertEqual(mach.xmm[0],
                         int.from_bytes(DATA[1:] + b"\x00", "little"))

    def test_register_movaps_unaffected(self):
        mach = step(b"\x0f\x28\xc1", x86_115.HEAP_BASE + 1)
        self.assertEqual(mach.xmm[0], int.from_bytes(DATA, "little"))


if __name__ == "__main__":
    unittest.main()
