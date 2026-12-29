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


def singles(*values):
    return sum(struct.unpack("<I", struct.pack("<f", value))[0] << (32 * index)
               for index, value in enumerate(values))


def doubles(*values):
    return sum(struct.unpack("<Q", struct.pack("<d", value))[0] << (64 * index)
               for index, value in enumerate(values))


class ClwbTests(unittest.TestCase):
    def test_clwb_and_clflushopt_decode_and_step(self):
        # 66 0f ae 33: clwb [rbx]; 66 0f ae 3b: clflushopt [rbx]
        for raw, name in (([0x66, 0x0F, 0xAE, 0x33], "clwb"),
                          ([0x66, 0x0F, 0xAE, 0x3B], "clflushopt")):
            row = x86_115.decode(window(raw), 0)
            self.assertEqual(row.op, name)
            machine = run(raw, regs={x86_115.RBX: x86_115.HEAP_BASE})
            self.assertEqual(machine.regs[x86_115.RBX],
                             x86_115.HEAP_BASE)

    def test_register_and_plain_forms_rejected(self):
        # register operand and the plain (CLFLUSH-group) encoding
        for raw in ([0x66, 0x0F, 0xAE, 0xF3], [0x0F, 0xAE, 0x33]):
            with self.assertRaises(x86_115.EvidenceError):
                x86_115.decode(window(raw), 0)


if __name__ == "__main__":
    unittest.main()
