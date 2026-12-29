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


class XtestTests(unittest.TestCase):
    def test_xtest_reports_no_transaction(self):
        # 0f 01 d6: xtest
        machine = run([0x0F, 0x01, 0xD6])
        self.assertTrue(machine.zf)
        self.assertNotIn("zf", machine.unsupported_flags)

    def test_serialize_steps(self):
        # 0f 01 e8: serialize
        machine = run([0x0F, 0x01, 0xE8],
                      regs={x86_115.RAX: 0x1234})
        self.assertEqual(machine.regs[x86_115.RAX], 0x1234)


if __name__ == "__main__":
    unittest.main()
