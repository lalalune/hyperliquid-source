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


def run(raw, xmm1=0):
    machine = x86_115.Machine(None)
    machine.xmm[0] = 0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
    machine.xmm[1] = xmm1
    machine.step(x86_115.decode(window(raw), 0))
    return machine.xmm[0]


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]



class EmmsTests(unittest.TestCase):
    def test_emms_steps_without_state_change(self):
        # 0f 77: emms
        machine = x86_115.Machine(None)
        machine.xmm[0] = 0x1234
        machine.regs[x86_115.RAX] = 0x5678
        machine.step(x86_115.decode(window([0x0F, 0x77]), 0))
        self.assertEqual(machine.xmm[0], 0x1234)
        self.assertEqual(machine.regs[x86_115.RAX], 0x5678)

    def test_prefixed_forms_stay_undecodable(self):
        for raw in ([0x66, 0x0F, 0x77], [0xF2, 0x0F, 0x77], [0xF3, 0x0F, 0x77]):
            with self.assertRaises(x86_115.EvidenceError):
                x86_115.decode(window(raw), 0)


if __name__ == "__main__":
    unittest.main()
