import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def decode(data):
    return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)


def run_op(data, left, right):
    machine = x86_115.Machine(None)
    machine.xmm[0] = left
    machine.xmm[1] = right
    machine.step(decode(data))
    return machine.xmm[0]


class MovntStoreTests(unittest.TestCase):
    """0F 2B MOVNTPS and 66 0F 2B MOVNTPD were undecodable,
    although MOVNTI/MOVNTDQ-style stores decode. Both are
    memory-only 16-byte stores; the register form is #UD."""

    def store(self, data):
        machine = x86_115.Machine(None)
        machine.memory.reset()
        machine.regs[x86_115.RAX] = x86_115.HEAP_BASE
        machine.xmm[0] = 0x0123456789ABCDEFFEDCBA9876543210
        machine.step(decode(data))
        return machine.memory.bytes_at(x86_115.HEAP_BASE, 16)

    def test_stores(self):
        want = (0x0123456789ABCDEFFEDCBA9876543210).to_bytes(16, "little")
        self.assertEqual(self.store(bytes([0x0F, 0x2B, 0x00])), want)
        self.assertEqual(self.store(bytes([0x66, 0x0F, 0x2B, 0x00])), want)

    def test_unaligned_refused(self):
        machine = x86_115.Machine(None)
        machine.memory.reset()
        machine.regs[x86_115.RAX] = x86_115.HEAP_BASE + 8
        with self.assertRaises(x86_115.Halt):
            machine.step(decode(bytes([0x0F, 0x2B, 0x00])))

    def test_register_form_refused(self):
        with self.assertRaises(x86_115.EvidenceError):
            decode(bytes([0x0F, 0x2B, 0xC8]))
        with self.assertRaises(x86_115.EvidenceError):
            decode(bytes([0x66, 0x0F, 0x2B, 0xC8]))


if __name__ == "__main__":
    unittest.main()
