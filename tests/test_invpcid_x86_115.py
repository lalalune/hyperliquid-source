import pathlib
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


class InvpcidTests(unittest.TestCase):
    def test_decode_and_step(self):
        # 66 0f 38 82 03: invpcid rax, [rbx]
        raw = [0x66, 0x0F, 0x38, 0x82, 0x03]
        self.assertEqual(x86_115.decode(window(raw), 0).op, "invpcid")
        machine = run(raw, regs={x86_115.RAX: 3,
                                 x86_115.RBX: x86_115.HEAP_BASE})
        self.assertEqual(machine.regs[x86_115.RAX], 3)

    def test_register_descriptor_and_bad_type(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x66, 0x0F, 0x38, 0x82, 0xC3]), 0)
        with self.assertRaises(x86_115.Halt):
            run([0x66, 0x0F, 0x38, 0x82, 0x03],
                regs={x86_115.RAX: 4, x86_115.RBX: x86_115.HEAP_BASE})


if __name__ == "__main__":
    unittest.main()
