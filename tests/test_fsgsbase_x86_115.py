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


class FsgsbaseTests(unittest.TestCase):
    def test_wrgsbase_then_rdgsbase_64(self):
        machine = x86_115.Machine(None)
        machine.regs[x86_115.RAX] = 0x00007F0000001000
        # f3 48 0f ae d8: wrgsbase rax
        machine.step(x86_115.decode(
            window([0xF3, 0x48, 0x0F, 0xAE, 0xD8]), 0))
        machine.regs[x86_115.RBX] = 0
        # f3 48 0f ae d3: rdgsbase rbx
        machine.step(x86_115.decode(
            window([0xF3, 0x48, 0x0F, 0xAE, 0xD3]), 0))
        self.assertEqual(machine.regs[x86_115.RBX], 0x00007F0000001000)

    def test_fs_32_bit_zero_extends(self):
        machine = x86_115.Machine(None)
        machine.regs[x86_115.RAX] = 0xFFFFFFFF00001000
        # f3 0f ae c8: wrfsbase eax (upper base bits zeroed)
        machine.step(x86_115.decode(
            window([0xF3, 0x0F, 0xAE, 0xC8]), 0))
        machine.regs[x86_115.RBX] = (1 << 64) - 1
        # f3 0f ae c3: rdfsbase ebx
        machine.step(x86_115.decode(
            window([0xF3, 0x0F, 0xAE, 0xC3]), 0))
        self.assertEqual(machine.regs[x86_115.RBX], 0x1000)

    def test_memory_form_rejected(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xF3, 0x0F, 0xAE, 0x03]), 0)


if __name__ == "__main__":
    unittest.main()
