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


class MovdiriTests(unittest.TestCase):
    def test_movdiri_32_and_64(self):
        # 0f 38 f9 03: movdiri [rbx], eax
        machine = run([0x0F, 0x38, 0xF9, 0x03],
                      regs={x86_115.RAX: 0xDEADBEEF,
                            x86_115.RBX: x86_115.HEAP_BASE})
        self.assertEqual(machine.memory.read(x86_115.HEAP_BASE, 4),
                         0xDEADBEEF)
        # 48 0f 38 f9 03: movdiri [rbx], rax
        machine = run([0x48, 0x0F, 0x38, 0xF9, 0x03],
                      regs={x86_115.RAX: 0x0123456789ABCDEF,
                            x86_115.RBX: x86_115.HEAP_BASE})
        self.assertEqual(machine.memory.read(x86_115.HEAP_BASE, 8),
                         0x0123456789ABCDEF)

    def test_movdiri_16_and_register_form_rejected(self):
        # 66 0f 38 f9 03: movdiri [rbx], ax
        machine = run([0x66, 0x0F, 0x38, 0xF9, 0x03],
                      regs={x86_115.RAX: 0xBEEF,
                            x86_115.RBX: x86_115.HEAP_BASE})
        self.assertEqual(machine.memory.read(x86_115.HEAP_BASE, 2), 0xBEEF)
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x0F, 0x38, 0xF9, 0xC3]), 0)


if __name__ == "__main__":
    unittest.main()
