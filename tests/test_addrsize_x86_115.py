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


def run(raw, xmm0=0, xmm1=0, regs=None, xmm2=0):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.xmm[2] = xmm2
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def lanes(*values):
    return sum(value << (32 * index)
               for index, value in enumerate(values))


def halts(case, raw, size):
    row = x86_115.decode(window(raw), 0)
    case.assertEqual(row.size, size)
    with case.assertRaises(x86_115.Halt):
        x86_115.Machine(None).step(row)


class AddrsizeTests(unittest.TestCase):
    def test_address_forms_decode_and_halt(self):
        halts(self, [0x67, 0x48, 0x8B, 0x00], 4)   # mov rax, [eax]
        halts(self, [0x67, 0xA1, 0, 0, 0, 0], 6)   # mov eax, moffs32
        halts(self, [0x67, 0xE3, 0x00], 3)         # jecxz
        halts(self, [0x67, 0xA4], 2)               # movsb, esi/edi

    def test_register_form_steps(self):
        # 67 89 d8: the address-size prefix is ignored on a
        # register-only form; steps as mov eax, ebx.
        m = run([0x67, 0x89, 0xD8], regs={0: 0xFFFFFFFF00000000, 3: 7})
        self.assertEqual(m.regs[0], 7)


if __name__ == "__main__":
    unittest.main()
