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


class SegovrTests(unittest.TestCase):
    def test_fs_gs_memory_decode_and_halt(self):
        # 64 48 8b 04 25 00000000: mov rax, fs:[0]
        halts(self, [0x64, 0x48, 0x8B, 0x04, 0x25, 0, 0, 0, 0], 9)
        # 65 a4: movsb with GS source override
        halts(self, [0x65, 0xA4], 2)

    def test_ignored_overrides_step(self):
        # ES/CS/SS/DS overrides are ignored in 64-bit mode and
        # an FS override on a register-only form is ignored too:
        # 3e/26/36/64 48 89 d8 all step as mov rax, rbx.
        for prefix in (0x3E, 0x26, 0x36, 0x64):
            m = run([prefix, 0x48, 0x89, 0xD8], regs={3: 7})
            self.assertEqual(m.regs[0], 7)


if __name__ == "__main__":
    unittest.main()
