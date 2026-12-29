import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(raw, xmm0=0, xmm1=0, regs=None):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def lanes(size, *values):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))


def fbits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]



class PrefetchpfxTests(unittest.TestCase):
    def test_66_f2_ignored_on_prefetch_hints(self):
        cases = (([0x66, 0x0F, 0x18, 0x03], "prefetchnta"),
                 ([0xF2, 0x0F, 0x18, 0x0B], "prefetcht0"),
                 ([0x66, 0xF2, 0x0F, 0x18, 0x13], "prefetcht1"))
        for raw, op in cases:
            row = x86_115.decode(window(raw), 0)
            self.assertEqual(row.op, op)
            run(raw, regs={3: 0xDEAD0000})  # hint: address never read

    def test_f3_still_not_decoded_here(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xF3, 0x0F, 0x18, 0x03]), 0)


if __name__ == "__main__":
    unittest.main()
