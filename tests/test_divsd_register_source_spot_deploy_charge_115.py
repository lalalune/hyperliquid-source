import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_scaled_u64 as cpu  # noqa: E402
import spot_deploy_charge_115 as mod  # noqa: E402


class StubImage:
    def __init__(self, raw):
        self.data = bytes(raw) + bytes(16)

    def fetch(self, va):
        return cpu.decode(self.data, va, va)

    def read_only(self, va):
        return None


def machine(raw):
    m = mod.Machine(StubImage(raw))
    m.xmm[0] = struct.pack("<d", 10.0) + b"\xAA" * 8
    m.xmm[1] = struct.pack("<d", 4.0) + bytes(8)
    # RCX holds the bits of 2.0: a GPR read would give 10/2 = 5.
    m.set_reg(cpu.RCX, struct.unpack("<Q", struct.pack("<d", 2.0))[0])
    m.set_reg(cpu.RAX, 0x1000)
    m.mem.update({0x1000 + i: b for i, b in
                  enumerate(struct.pack("<d", 5.0))})
    m.step()
    return m


class DivsdSourceTests(unittest.TestCase):
    def test_divsd_register_source_reads_xmm(self):
        # f2 0f 5e c1 = divsd xmm0, xmm1 -> 10/4 = 2.5
        m = machine([0xF2, 0x0F, 0x5E, 0xC1])
        self.assertEqual(struct.unpack("<d", m.xmm[0][:8])[0], 2.5)
        self.assertEqual(m.xmm[0][8:], b"\xAA" * 8)

    def test_divsd_memory_source_unchanged(self):
        # f2 0f 5e 00 = divsd xmm0, [rax] -> 10/5 = 2.0
        m = machine([0xF2, 0x0F, 0x5E, 0x00])
        self.assertEqual(struct.unpack("<d", m.xmm[0][:8])[0], 2.0)

    def test_divsd_unknown_register_source_is_unknown(self):
        m = mod.Machine(StubImage([0xF2, 0x0F, 0x5E, 0xC1]))
        m.xmm[0] = struct.pack("<d", 10.0) + bytes(8)
        m.step()  # xmm1 unset: result unknown, not a crash/GPR read
        self.assertIsNone(m.xmm[0])


if __name__ == "__main__":
    unittest.main()
